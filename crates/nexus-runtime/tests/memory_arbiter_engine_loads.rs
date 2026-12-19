// =============================================================================
// File: crates/nexus-runtime/tests/memory_arbiter_engine_loads.rs
// Scope: UNX-RUN-25 engine wiring - the memory arbiter admits, evicts and refuses REAL engine loads
//        (docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md, row UNX-RUN-25).
// Purpose: Proves that once a `cpu` ceiling is set, (1) a load that cannot fit is refused before any weight is
//          read, (2) a load that fits after eviction unloads the least recently used idle engine, (3) an engine a
//          request holds is never a victim (the new load is refused instead), (4) a pinned component reservation
//          is respected, (5) unloading releases the reservation, and (6) without a ceiling nothing changes.
// Trust boundaries: synthetic model files in a per-test folder under Cargo's target temp dir; no network.
// Security controls exercised: CWE-400 / CWE-770 (bounded model memory, fail closed), CWE-362 (no unload while
//          in use; cache and arbiter change under one lock).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), tokio (already dev dependencies).
// =============================================================================

use std::path::PathBuf;
use std::sync::Arc;

use nexus_ollama::{
    build_synthetic_moe_safetensors, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::RuntimeAppState;

/// Builds `models/<name>.nexus` copies of the synthetic MoE fixture and returns the models folder.
fn models_dir(label: &str, names: &[&str]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("arbiter_{label}_{}", std::process::id()));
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

/// The engine owners the arbiter holds on `cpu`, sorted (labels are `engine:<name>:<hash>`).
async fn engine_owners(state: &RuntimeAppState) -> Vec<String> {
    let arb = state.memory_arbiter.read().await;
    let mut v: Vec<String> = arb
        .reservations_on("cpu")
        .into_iter()
        .filter(|r| r.owner.starts_with("engine:"))
        .map(|r| r.owner.split(':').nth(1).unwrap_or("").to_string())
        .collect();
    v.sort();
    v
}

async fn set_ceiling(state: &RuntimeAppState, bytes: u64) {
    state
        .memory_arbiter
        .write()
        .await
        .set_budget("cpu", bytes)
        .unwrap();
}

/// True when the pre-load check (sized by the model FILE) can never admit a load that the engine's own RAM
/// estimate would allow: the file is larger than the estimate (seen on the Windows PC pass, 2026-12-08: estimate
/// 17,664 B, file 167,168 B, because the estimate depends on the host's RAM budget and tier plan). The tests that
/// size a ceiling from `fp` assume file <= estimate (true on the Linux cloud host); on a host where it is not
/// they cannot construct their scenario, so they say so and stop instead of failing on host sizing.
fn sizing_not_comparable(models: &std::path::Path, name: &str, fp: u64) -> bool {
    let file = std::fs::metadata(models.join(format!("{name}.nexus")))
        .map(|m| m.len())
        .unwrap_or(0);
    if file > fp {
        eprintln!("SKIPPED: model file {file} B > engine RAM estimate {fp} B on this host; the ceiling cannot be sized from the estimate");
        return true;
    }
    false
}

/// Loads `probe` under a huge ceiling and returns its reserved bytes (the engine RAM estimate).
async fn footprint(state: &RuntimeAppState, name: &str) -> u64 {
    set_ceiling(state, 1 << 40).await;
    state.get_or_load_engine(name).await.unwrap();
    let arb = state.memory_arbiter.read().await;
    arb.reservations_on("cpu")
        .iter()
        .find(|r| r.owner.contains(name))
        .unwrap()
        .bytes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_ceiling_loads_are_unchanged_and_unrecorded() {
    let models = models_dir("none", &["a", "b"]);
    let state = RuntimeAppState::new(&models, Some(1024));
    state.get_or_load_engine("a").await.unwrap();
    state.get_or_load_engine("b").await.unwrap();
    assert_eq!(state.loaded_count().await, 2);
    assert!(
        engine_owners(&state).await.is_empty(),
        "no ceiling: bookkeeping stays empty"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_load_that_cannot_fit_is_refused_before_it_is_cached() {
    let models = models_dir("refuse", &["a"]);
    let state = RuntimeAppState::new(&models, Some(1024));
    set_ceiling(&state, 1024).await;
    let err = match state.get_or_load_engine("a").await {
        Ok(_) => panic!("a load over the ceiling must be refused"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("memory arbiter refused the load"), "{err}");
    assert!(
        err.contains("device 'cpu'"),
        "the why carries the arithmetic: {err}"
    );
    assert_eq!(state.loaded_count().await, 0);
    assert!(engine_owners(&state).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_the_ceiling_unloads_the_least_recently_used_idle_engine() {
    let models = models_dir("lru", &["a", "b", "c"]);
    let state = RuntimeAppState::new(&models, Some(1024));
    let fp = footprint(&state, "a").await;
    assert!(fp > 0);
    if sizing_not_comparable(&models, "a", fp) {
        return;
    }
    // Room for two engines.
    set_ceiling(&state, 2 * fp + fp / 2).await;
    state.get_or_load_engine("b").await.unwrap();
    // Touch `a` so `b` is the least recently used.
    state.get_or_load_engine("a").await.unwrap();
    state.get_or_load_engine("c").await.unwrap();
    assert_eq!(state.loaded_count().await, 2);
    assert_eq!(engine_owners(&state).await, vec!["a", "c"]);
    // `a` stayed loaded (no new load); `b` was really unloaded and loads again (evicting `c`, now the oldest).
    let loads = state.load_flight_stats().0;
    state.get_or_load_engine("a").await.unwrap();
    assert_eq!(state.load_flight_stats().0, loads, "a stayed loaded");
    state.get_or_load_engine("b").await.unwrap();
    assert_eq!(
        state.load_flight_stats().0,
        loads + 1,
        "b was unloaded and reloads"
    );
    assert_eq!(engine_owners(&state).await, vec!["a", "b"]);
    let arb = state.memory_arbiter.read().await;
    assert!(
        arb.reserved_bytes("cpu") <= 2 * fp + fp / 2,
        "never past the ceiling"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_in_use_is_never_a_victim_and_unload_releases() {
    let models = models_dir("busy", &["a", "b"]);
    let state = Arc::new(RuntimeAppState::new(&models, Some(1024)));
    let fp = footprint(&state, "a").await;
    if sizing_not_comparable(&models, "a", fp) {
        return;
    }
    let held = state.get_or_load_engine("a").await.unwrap();
    set_ceiling(&state, fp + fp / 2).await;
    let err = match state.get_or_load_engine("b").await {
        Ok(_) => panic!("must refuse rather than unload an engine in use"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("memory arbiter refused the load"), "{err}");
    assert_eq!(state.loaded_count().await, 1);
    // The temporary pin did not leak into the shared state.
    {
        let arb = state.memory_arbiter.read().await;
        assert!(arb.reservations_on("cpu").iter().all(|r| !r.pinned));
    }
    drop(held);
    // Idle now: `b` replaces `a`.
    state.get_or_load_engine("b").await.unwrap();
    assert_eq!(state.loaded_count().await, 1);
    assert_eq!(engine_owners(&state).await, vec!["b"]);
    // A pinned component reservation (memory routes) is respected: `a` cannot fit next to it.
    set_ceiling(&state, 2 * fp + fp / 2).await;
    state
        .memory_arbiter
        .write()
        .await
        .reserve(
            "component:tts",
            "cpu",
            fp,
            true,
            nexus_runtime::memory_arbiter::ArbiterPolicy::Lru,
        )
        .unwrap();
    // `b` is idle, so it is evicted for `a`; the pinned component stays. (The pre-load check sizes the load by
    // its file, which for this fixture is a little larger than the engine's RAM estimate, hence the margin.)
    state.get_or_load_engine("a").await.unwrap();
    assert_eq!(engine_owners(&state).await, vec!["a"]);
    // Lowering the ceiling below what is reserved: evicting `a` cannot make room next to the pinned component,
    // so the load is refused and the why names the pinned bytes.
    set_ceiling(&state, fp + fp * 3 / 4).await;
    let err = match state.get_or_load_engine("b").await {
        Ok(_) => panic!(
            "pinned bytes cannot be evicted: {}",
            state.memory_arbiter.read().await.state_json()
        ),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("pinned bytes cannot be evicted"), "{err}");
}
