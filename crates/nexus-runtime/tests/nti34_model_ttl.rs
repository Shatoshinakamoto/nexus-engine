//! tests/nti34_model_ttl.rs -- per-model idle TTL on load requests (plan NTI-34).
//!
//! Purpose: NEXUS Desktop loads a model with `nexus_ttl_secs` (its per-model TTL from My Models). The runtime must
//! accept 0 and 60..=604,800, refuse other values with 400 before loading anything, show `expires_at` in
//! `/api/ps` while the TTL runs, clear it on eject, and not take Ollama's habitual `keep_alive: "5m"` as a TTL.
//! The unload itself is covered by `model_ttl::tests` (expiry rule) and the sweep task; waiting 60 s here would
//! slow the suite, so expiry is driven through `model_ttl::take_expired` with a future instant.
//! Security: 127.0.0.1 only, synthetic model, no secrets (CWE-20 range checks are what is tested).

use nexus_runtime::{build_router, RuntimeAppState};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[tokio::test]
async fn load_with_ttl_sets_expiry_and_bad_values_are_refused() {
    let dir = std::env::temp_dir().join(format!("nexus-nti34-ttl-{}", std::process::id()));
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    nexus_ollama::build_synthetic_transformer_gguf(&models.join("ttlmodel.gguf")).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let ps = |c: reqwest::Client, base: String| async move {
        c.get(format!("{base}/api/ps"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };

    for bad in [1u64, 59, 604_801] {
        let r = c
            .post(format!("{base}/api/generate"))
            .json(&serde_json::json!({"model": "ttlmodel", "nexus_ttl_secs": bad}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "ttl {bad}");
    }
    let p = ps(c.clone(), base.clone()).await;
    assert!(
        !p.to_string().contains("ttlmodel"),
        "a refused TTL loads nothing: {p}"
    );

    // Ollama's keep_alive "5m" is not taken as a TTL: the default idle time applies (`memory_release.rs`, 30 minutes).
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "ttlmodel", "keep_alive": "5m"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let p = ps(c.clone(), base.clone()).await;
    let in_10_min = Instant::now() + Duration::from_secs(600);
    assert_ne!(p["models"][0]["expires_at"], "", "{p}");
    assert!(
        !nexus_runtime::model_ttl::take_expired(in_10_min).contains(&"ttlmodel".to_string()),
        "not unloaded after 5 minutes"
    );

    // NEXUS TTL: expiry shown.
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "ttlmodel", "nexus_ttl_secs": 600}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let p = ps(c.clone(), base.clone()).await;
    let exp = p["models"][0]["expires_at"].as_str().unwrap().to_string();
    assert!(exp.ends_with('Z') && exp.len() == 20, "{p}");
    // The sweep's rule picks it once its idle time has passed.
    assert!(
        !nexus_runtime::model_ttl::take_expired(Instant::now()).contains(&"ttlmodel".to_string())
    );
    nexus_runtime::model_ttl::set("ttlmodel", Some(Duration::from_secs(600)));
    assert!(
        nexus_runtime::model_ttl::take_expired(Instant::now() + Duration::from_secs(601))
            .contains(&"ttlmodel".to_string())
    );

    // Eject clears it.
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "ttlmodel", "nexus_ttl_secs": 600}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "ttlmodel", "keep_alive": 0}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(nexus_runtime::model_ttl::expires_at("ttlmodel").is_none());
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
