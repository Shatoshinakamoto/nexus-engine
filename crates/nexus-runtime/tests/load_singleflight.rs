// =============================================================================
// File: crates/nexus-runtime/tests/load_singleflight.rs
// Scope: AR-01, the arena-nexus-engine suggestion NX-01 / chapter 37 P0 "one model load per model identity"
//        (docs/research/arena-suggestions-audit.md).
// Purpose: Proves that many concurrent first requests for one model start exactly one load and all receive the
//          same engine, that a different model still loads on its own, and that failing loads leave no waiter
//          stuck (every caller gets an error and a later request may retry).
// Trust boundaries: synthetic model files in a per-test folder under Cargo's target temp dir; no network.
// Security controls exercised: CWE-400 (duplicate concurrent loads of one model), CWE-362 (first-load race),
//          CWE-22 (path-like names still refused before any load turn is taken).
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
        .join(format!("load_sf_{label}_{}", std::process::id()));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_requests_share_one_load() {
    let models = models_dir("share", &["moe", "other"]);
    let state = Arc::new(RuntimeAppState::new(&models, Some(1024)));
    let mut tasks = Vec::new();
    for i in 0..24 {
        let st = Arc::clone(&state);
        // Two thirds ask for `moe`, one third for `other`, all at once.
        let name = if i % 3 == 2 { "other" } else { "moe" };
        tasks.push(tokio::spawn(async move {
            (name, st.get_or_load_engine(name).await.expect("loads"))
        }));
    }
    let mut moe = Vec::new();
    let mut other = Vec::new();
    for t in tasks {
        let (n, e) = t.await.unwrap();
        if n == "moe" {
            moe.push(e)
        } else {
            other.push(e)
        }
    }
    // Every caller of one model got the very same engine object.
    assert!(moe.iter().all(|e| Arc::ptr_eq(e, &moe[0])));
    assert!(other.iter().all(|e| Arc::ptr_eq(e, &other[0])));
    let (loads, waits) = state.load_flight_stats();
    // Exactly one load per model; every other caller either hit the cache or waited for that load.
    assert_eq!(loads, 2, "one load per model, got {loads}");
    assert!(waits <= 22, "waits {waits}");
    // A later request is a plain cache hit: no new load, no new wait.
    let again = state.get_or_load_engine("moe").await.unwrap();
    assert!(Arc::ptr_eq(&again, &moe[0]));
    assert_eq!(state.load_flight_stats().0, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_loads_release_every_waiter() {
    let models = models_dir("fail", &[]);
    let state = Arc::new(RuntimeAppState::new(&models, Some(1024)));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let st = Arc::clone(&state);
        tasks.push(tokio::spawn(async move {
            st.get_or_load_engine("absent-model").await.is_err()
        }));
    }
    for t in tasks {
        assert!(
            t.await.unwrap(),
            "a missing model must be an error for every caller"
        );
    }
    // Failures are not cached: each waiter retried in turn (one at a time), so later requests may succeed.
    assert_eq!(state.load_flight_stats().0, 8);
    // SECURITY: names are validated before a load turn is taken (CWE-22): no load is counted for these.
    for bad in ["../x", "a/b", ""] {
        assert!(state.get_or_load_engine(bad).await.is_err());
    }
    assert_eq!(state.load_flight_stats().0, 8);
}
