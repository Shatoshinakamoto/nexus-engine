// =============================================================================
// File: crates/nexus-runtime/tests/p2p_split_routes.rs
// Purpose: Live HTTP test of the read-only split status route (src/p2p_split.rs, NEXUS Desktop P2P-AI Network Split
//          page). Its own test file because the control switch and NEXUS_P2P_GATEWAY_SETUP_DIR are process-wide.
// Security controls exercised: deny by default (NIST AC-3), no setup folder fails closed, request path/query never
//          used (CWE-22), bounded and link-free reads (CWE-400, CWE-59), engine allow-list (CWE-20), control
//          characters stripped from logs (CWE-117), foreign Origin refused (CWE-346), no write method (405).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

#[tokio::test]
async fn split_status_is_read_only_bounded_and_deny_by_default() {
    let dir = std::env::temp_dir().join(format!("nexus-p2psplit-{}", std::process::id()));
    let setup = dir.join("setup");
    std::fs::create_dir_all(setup.join("split/logs")).unwrap();
    std::fs::write(setup.join("setup.sh"), "#!/bin/sh\n").unwrap();
    let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let url = format!("{base}/v1/nexus/p2p/control/split");

    // SECURITY: deny by default.
    let r = c.get(&url).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "p2p_control_off");
    nexus_runtime::p2p_control::enable();

    // SECURITY: no setup folder configured fails closed.
    std::env::remove_var("NEXUS_P2P_GATEWAY_SETUP_DIR");
    let r = c.get(&url).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert_eq!(
        r.json::<Value>().await.unwrap()["code"],
        "gateway_not_configured"
    );

    std::env::set_var("NEXUS_P2P_GATEWAY_SETUP_DIR", &setup);

    // A setup without a split model: configured false.
    let v: Value = c.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["configured"], false);
    assert_eq!(v["helper_found"], false);

    // A real state with a hostile engine word, control characters in the logs, and unknown fields.
    std::fs::write(
        setup.join("split/state.json"),
        json!({
            "schema": "p2p-split-local/1", "model_name": "llama-70b\u{7}", "arch": "llama", "layers": 80, "split": 40,
            "backend": "cuda", "head_gpu": 0, "tail_gpu": 1, "model_bytes": 42_000_000_000u64,
            "engine": "rm -rf /", "secret_key": "must-not-appear-0123"
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        setup.join("split/run.json"),
        json!({"engine": "nexus", "reason": "parity listed\u{1b}[31m"}).to_string(),
    )
    .unwrap();
    let noisy: String = (0..40)
        .map(|i| format!("stage line {i}\u{1b}[2J\n"))
        .collect();
    std::fs::write(setup.join("split/logs/helper.log"), noisy).unwrap();
    // A log far over the cap: only its end is read.
    std::fs::write(
        setup.join("split/logs/tail.log"),
        "a\n".repeat(400_000) + "last line\n",
    )
    .unwrap();
    let r = c
        .get(format!("{url}?path=/etc/passwd&dir=../.."))
        .send()
        .await
        .unwrap();
    let text = r.text().await.unwrap();
    assert!(
        !text.contains("must-not-appear"),
        "unknown state fields must not pass"
    );
    assert!(
        !text.contains('\u{1b}') && !text.contains("\\u001b"),
        "control characters are stripped"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["configured"], true);
    assert_eq!(v["model_name"], "llama-70b");
    assert_eq!(
        v["engine"], "auto",
        "an engine outside the allow-list reads as auto"
    );
    assert_eq!(v["last_engine"], "nexus");
    assert_eq!(v["helper_log"].as_array().unwrap().len(), 12);
    assert_eq!(
        v["tail_log"].as_array().unwrap().last().unwrap(),
        "last line"
    );
    assert_eq!(v["head_log"].as_array().unwrap().len(), 0);

    // SECURITY: an oversized state file reads as not configured (bounded read, CWE-400).
    std::fs::write(
        setup.join("split/state.json"),
        format!(
            "{{\"schema\":\"p2p-split-local/1\",\"pad\":\"{}\"}}",
            "x".repeat(70_000)
        ),
    )
    .unwrap();
    let v: Value = c.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["configured"], false);

    // SECURITY: a link planted as the state file is not followed (CWE-59).
    #[cfg(unix)]
    {
        let outside = dir.join("outside.json");
        std::fs::write(
            &outside,
            json!({"schema": "p2p-split-local/1", "model_name": "linked"}).to_string(),
        )
        .unwrap();
        std::fs::remove_file(setup.join("split/state.json")).unwrap();
        std::os::unix::fs::symlink(&outside, setup.join("split/state.json")).unwrap();
        let v: Value = c.get(&url).send().await.unwrap().json().await.unwrap();
        assert_eq!(v["configured"], false);
    }

    // SECURITY: read-only: no write method exists on this route.
    let r = c
        .post(&url)
        .json(&json!({"start": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 405);

    // SECURITY: a foreign Origin is refused by the management guard (CWE-346).
    let r = c
        .get(&url)
        .header("Origin", "https://attacker.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let _ = std::fs::remove_dir_all(&dir);
}
