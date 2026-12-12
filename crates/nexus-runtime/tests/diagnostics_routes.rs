// =============================================================================
// @security NIST SP 800-53 PT-2 / AC-3 / SC-7, CWE-306, CWE-346, CWE-359, CWE-200.
// File: crates/nexus-runtime/tests/diagnostics_routes.rs
// Scope: storage plan tasks DIAG-1 (local diagnostics log) and DIAG-4 (its management routes),
//        docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md.
// Purpose: checks that
//            - the switch is off by default and nothing is recorded while it is off;
//            - with it on, a finished generation adds one numbers-only record (no text, no model name);
//            - GET / export / delete work and the bundle carries no path or text;
//            - all three routes refuse calls without the management token (401) and cross-origin calls (403).
// Trust boundaries: a loopback test server on a random port; a temporary models folder.
// Dependencies: nexus_runtime, reqwest, tokio (dev).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::diagnostics_store::{self, SWITCH_ID};
use nexus_runtime::server::{build_router, RuntimeAppState};

fn result() -> nexus_runtime::GenerationResult {
    serde_json::from_value(serde_json::json!({
        "text": "a private answer", "token_ids": [1, 2, 3], "prompt_tokens": 11, "generated_tokens": 3,
        "ttft_ms": 120.5, "total_ms": 300.0, "tokens_per_sec": 16.6, "active_param_ratio": 1.0,
        "experts_evaluated": 0, "experts_skipped": 0, "kv_cache_bytes": 4096, "ssm_state_bytes": 0,
        "finish_reason": "stop"
    }))
    .unwrap()
}

#[tokio::test]
async fn diagnostics_log_is_opt_in_numbers_only_and_management_guarded() {
    let dir = std::env::temp_dir().join(format!("nexus_diag_routes_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut state = RuntimeAppState::new(&dir, Some(512));
    state.management_token = Some("test-token".into());
    let state = Arc::new(state);

    // Off by default: recording is a no-op.
    assert!(!state.safeguards.read().await.is_enabled(SWITCH_ID));
    diagnostics_store::record(&state, "secret-model-name.nexus", &result()).await;
    assert!(state.diagnostics.records().is_empty());

    // On: one numbers-only record.
    state
        .safeguards
        .write()
        .await
        .toggle_safeguard(SWITCH_ID, true, None, None, None)
        .unwrap();
    diagnostics_store::record(&state, "secret-model-name.nexus", &result()).await;
    let recs = state.diagnostics.records();
    assert_eq!(recs.len(), 1);
    assert_eq!((recs[0].prompt_tokens, recs[0].generated_tokens), (11, 3));
    let json = serde_json::to_string(&recs[0]).unwrap();
    assert!(
        !json.contains("secret") && !json.contains("private answer"),
        "{json}"
    );

    let app = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();

    // Guarded: no token -> 401, foreign origin -> 403, for all three routes.
    for (method, path) in [
        ("GET", "/v1/nexus/diagnostics"),
        ("POST", "/v1/nexus/diagnostics/export"),
        ("POST", "/v1/nexus/diagnostics/delete"),
    ] {
        let req = |auth: bool, origin: Option<&str>| {
            let mut r = if method == "GET" {
                client.get(format!("{base}{path}"))
            } else {
                client.post(format!("{base}{path}"))
            };
            if auth {
                r = r.bearer_auth("test-token");
            }
            if let Some(o) = origin {
                r = r.header("Origin", o);
            }
            r
        };
        assert_eq!(
            req(false, None).send().await.unwrap().status(),
            401,
            "{path} without token"
        );
        assert_eq!(
            req(true, Some("https://evil.example"))
                .send()
                .await
                .unwrap()
                .status(),
            403,
            "{path} cross-origin"
        );
    }

    let get: serde_json::Value = client
        .get(format!("{base}/v1/nexus/diagnostics"))
        .bearer_auth("test-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get["enabled"], true);
    assert_eq!(get["records"].as_array().unwrap().len(), 1);

    let export = client
        .post(format!("{base}/v1/nexus/diagnostics/export"))
        .bearer_auth("test-token")
        .send()
        .await
        .unwrap();
    assert_eq!(export.status(), 200);
    let text = export.text().await.unwrap();
    let dir_str = dir.to_string_lossy().to_string();
    assert!(
        !text.contains(&dir_str) && !text.contains("secret") && !text.contains("private answer"),
        "{text}"
    );
    let bundle: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(bundle["summary"]["records"], 1);
    // DIAG-1 storage facts: present as a key; null until a desktop slice run happened in this process.
    assert!(bundle.as_object().unwrap().contains_key("last_slice_run"));

    let del: serde_json::Value = client
        .post(format!("{base}/v1/nexus/diagnostics/delete"))
        .bearer_auth("test-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del["deleted"], 1);
    assert!(state.diagnostics.records().is_empty());

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
