//! tests/loaded_models_memory.rs -- loaded models are listed, ejected and give their memory back (owner report 2026-12-26).
//!
//! Purpose: NEXUS Desktop shows the loaded models and ejects them under the names of its model lists, which carry the
//! container suffix (`foo.nxm`, `foo.nexus`). These tests drive the real server over HTTP and check that such an eject
//! really unloads, that the answer says whether it did, that `GET /api/ps` gives the names, the memory and the expiry a
//! client needs, and that old idle models go before a new one is read.
//! Trust boundary: 127.0.0.1 only, synthetic models in a folder under Cargo's target temp dir, no secrets.
//! Security controls exercised: CWE-400 / CWE-770 (bounded model memory), CWE-362 (a model in use is never taken).
//! Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), nexus_tls, tokio, axum (already dev dependencies).

use nexus_ollama::{
    build_synthetic_moe_safetensors, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::residency::ResidencyPolicy;
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// A models folder with one `<name>.nexus` per name.
fn models_dir(label: &str, names: &[&str]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("loaded_{label}_{}", std::process::id()));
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

/// Starts the server; returns its base URL.
async fn serve(state: Arc<RuntimeAppState>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = build_router(state);
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

/// `POST /api/generate` without a prompt: loads, or unloads with `keep_alive: 0`.
async fn load_or_eject(base: &str, body: Value) -> Value {
    let r = nexus_tls::http_client()
        .post(format!("{base}/api/generate"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

async fn ps(base: &str) -> Value {
    let r = nexus_tls::http_client()
        .get(format!("{base}/api/ps"))
        .send()
        .await
        .unwrap();
    r.json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_is_ejected_under_the_name_the_lists_show() {
    let state = Arc::new(RuntimeAppState::new(
        models_dir("eject", &["lme-foo"]),
        Some(1024),
    ));
    let base = serve(Arc::clone(&state)).await;
    load_or_eject(&base, json!({"model": "lme-foo.nexus"})).await;

    let p = ps(&base).await;
    let m = &p["models"][0];
    assert_eq!(m["name"], "lme-foo", "{p}");
    let names = m["nexus_names"].as_array().unwrap();
    assert!(names.contains(&json!("lme-foo.nexus")), "{p}");
    assert_eq!(m["nexus_in_use"], false);
    assert!(m["nexus_memory"]["estimated_bytes"].as_u64().unwrap() > 0);
    // A model loaded without a choice does not stay for ever.
    assert!(m["expires_at"].as_str().unwrap().ends_with('Z'), "{p}");
    assert_eq!(p["nexus_components"], json!([]));

    let eject = json!({"model": "lme-foo.nexus", "keep_alive": 0});
    let done = load_or_eject(&base, eject.clone()).await;
    assert_eq!(done["nexus_unloaded"], true, "{done}");
    assert_eq!(state.loaded_count().await, 0);
    assert_eq!(ps(&base).await["models"], json!([]));
    assert!(nexus_runtime::model_ttl::expires_at("lme-foo").is_none());
    // Nothing left to eject: said, not hidden.
    let again = load_or_eject(&base, eject).await;
    assert_eq!(again["nexus_unloaded"], false, "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chosen_time_is_kept_under_the_listed_name() {
    let state = Arc::new(RuntimeAppState::new(
        models_dir("ttl", &["lmt-foo"]),
        Some(1024),
    ));
    let base = serve(state).await;
    // 0 = keep until ejected.
    load_or_eject(
        &base,
        json!({"model": "lmt-foo.nexus", "nexus_ttl_secs": 0}),
    )
    .await;
    assert_eq!(ps(&base).await["models"][0]["expires_at"], "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_budget_unloads_old_models_and_never_refuses() {
    let state = RuntimeAppState::new(models_dir("soft", &["lms-a", "lms-b"]), Some(1024));
    let held = state.get_or_load_engine("lms-a").await.unwrap();
    // Smaller than one model.
    state.residency.set_policy(ResidencyPolicy {
        budget_bytes: Some(1),
        soft: true,
        ..ResidencyPolicy::default()
    });
    // `lms-a` is in use: it stays, and `lms-b` loads all the same.
    state.get_or_load_engine("lms-b").await.unwrap();
    assert_eq!(state.loaded_count().await, 2);
    drop(held);
    // Both idle now: loading one again under its own name unloads nothing, a new load clears the others.
    state.unload_least_recent_idle(Duration::ZERO).await;
    assert_eq!(state.loaded_count().await, 1);
    state.get_or_load_engine("lms-a").await.unwrap();
    assert_eq!(state.loaded_count().await, 1, "the idle model made room");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn low_memory_takes_the_oldest_idle_model_and_no_other() {
    let state = RuntimeAppState::new(models_dir("low", &["lml-a", "lml-b"]), Some(1024));
    let held = state.get_or_load_engine("lml-a").await.unwrap();
    state.get_or_load_engine("lml-b").await.unwrap();
    // Used a moment ago: nobody loses a model between two messages.
    let minute = Duration::from_secs(60);
    assert_eq!(state.unload_least_recent_idle(minute).await, None);
    // `lml-a` is older but in use.
    let gone = state.unload_least_recent_idle(Duration::ZERO).await;
    assert_eq!(gone.as_deref(), Some("lml-b"));
    assert_eq!(state.unload_least_recent_idle(Duration::ZERO).await, None);
    drop(held);
    let gone = state.unload_least_recent_idle(Duration::ZERO).await;
    assert_eq!(gone.as_deref(), Some("lml-a"));
}
