// =============================================================================
// File: crates/nexus-runtime/tests/residency_budget.rs
// Scope: RTM-9 one memory budget across loaded models (docs/roadmap/RUNTIME-METHODS-PLAN.md).
// Purpose: Proves that models fitting the budget stay loaded together and are served alternately with no reload,
//          that a model over the budget unloads the least recently used idle model, and that a model in use by a
//          request is never unloaded (the new load is refused instead, failing closed).
// Trust boundaries: synthetic model files in a per-test folder under Cargo's target temp dir; no network.
// Security controls exercised: CWE-400 / CWE-770 (bounded model memory), CWE-362 (no unload while in use).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), tokio (already dev dependencies).
// =============================================================================

use std::path::PathBuf;
use std::sync::Arc;

use nexus_ollama::{
    build_synthetic_moe_safetensors, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::residency::ResidencyPolicy;
use nexus_runtime::RuntimeAppState;

/// Builds `models/<name>.nexus` copies of the synthetic MoE fixture and returns the models folder.
fn models_dir(label: &str, names: &[&str]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("residency_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (src, models) = (dir.join("src"), dir.join("models"));
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&models).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    for n in names {
        compile_safetensors(&src, &models.join(format!("{n}.nexus")), &opts).unwrap();
    }
    models
}

fn budget(bytes: u64, pins: &[&str]) -> ResidencyPolicy {
    ResidencyPolicy {
        budget_bytes: Some(bytes),
        soft: false,
        pinned: pins.iter().map(|s| s.to_string()).collect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn models_that_fit_stay_loaded_and_alternate_without_reload() {
    let models = models_dir("fit", &["a", "b"]);
    let state = RuntimeAppState::new(&models, Some(1024));
    let fp = state
        .get_or_load_engine("a")
        .await
        .unwrap()
        .tier_plan()
        .estimated_ram_footprint_bytes;
    assert!(fp > 0);
    state.residency.set_policy(budget(3 * fp, &[]));
    for i in 0..6 {
        let name = if i % 2 == 0 { "b" } else { "a" };
        state.get_or_load_engine(name).await.unwrap();
    }
    assert_eq!(state.load_flight_stats().0, 2, "each model loaded once");
    assert_eq!(state.loaded_count().await, 2);
    assert_eq!(state.residency.evictions(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_budget_unloads_least_recently_used_idle_model() {
    let models = models_dir("lru", &["a", "b", "c"]);
    let state = RuntimeAppState::new(&models, Some(1024));
    let fp = state
        .get_or_load_engine("a")
        .await
        .unwrap()
        .tier_plan()
        .estimated_ram_footprint_bytes;
    // Room for two models.
    state.residency.set_policy(budget(2 * fp + fp / 2, &[]));
    state.get_or_load_engine("b").await.unwrap();
    // Touch `a` so `b` is the least recently used.
    state.get_or_load_engine("a").await.unwrap();
    state.get_or_load_engine("c").await.unwrap();
    assert_eq!(state.loaded_count().await, 2);
    assert_eq!(state.residency.evictions(), 1);
    // `a` is still resident (no new load); `b` was unloaded and loads again.
    let loads = state.load_flight_stats().0;
    state.get_or_load_engine("a").await.unwrap();
    assert_eq!(state.load_flight_stats().0, loads, "a stayed loaded");
    state.get_or_load_engine("b").await.unwrap();
    assert_eq!(
        state.load_flight_stats().0,
        loads + 1,
        "b was unloaded and reloads"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_in_use_or_pinned_is_never_unloaded() {
    let models = models_dir("busy", &["a", "b"]);
    let state = Arc::new(RuntimeAppState::new(&models, Some(1024)));
    let held = state.get_or_load_engine("a").await.unwrap();
    let fp = held.tier_plan().estimated_ram_footprint_bytes;
    state.residency.set_policy(budget(fp + fp / 2, &[]));
    // `a` is held by a "request": loading `b` must be refused, not unload `a`.
    let err = match state.get_or_load_engine("b").await {
        Ok(_) => panic!("load past the budget must be refused"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("NEXUS_RESIDENCY_BUDGET_MB"), "{err}");
    assert_eq!(state.loaded_count().await, 1);
    drop(held);
    // Pinned: same refusal even when idle.
    state.residency.set_policy(budget(fp + fp / 2, &["a"]));
    assert!(state.get_or_load_engine("b").await.is_err());
    // Unpinned and idle: `b` now replaces `a`.
    state.residency.set_policy(budget(fp + fp / 2, &[]));
    state.get_or_load_engine("b").await.unwrap();
    assert_eq!(state.loaded_count().await, 1);
    assert_eq!(state.residency.evictions(), 1);
}
