//! CAP-435 contract test: memory-mapped ring IPC between nexus-proxy, nexus-runtime and the Node mcp-gateway.
//!
//! Purpose: one real runtime router (`nexus_runtime::server::build_router`) is served over a ring directory
//! (`nexus_runtime::ipc_ring_server`); then three different peers use it:
//!   * a Rust ring client (what any local Rust service uses),
//!   * the proxy's own catalog fetch (`nexus_proxy::upstream::runtime_models` with `NEXUS_RUNTIME_RING_DIR`
//!     set and an HTTP runtime URL that is unreachable, so only the ring can have answered),
//!   * a separate Node.js process running `packages/mcp-gateway/src/ipc/ring.ts` (pread/pwrite on the same
//!     files).
//!     The runtime's own middleware answers over the ring too: a management route without the token is refused,
//!     and absolute URLs / other methods are refused before any route runs.
//!     Security: temp dirs are 0700; the ring dir is private to this uid; the management token is not sent.
//!     Honest limits: only non-streaming JSON routes go over the ring (SSE chat stays HTTP); Windows keeps HTTP.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
#![cfg(unix)]

use nexus_fm_sys::ipc_ring::{make_ring_dir, RingClient};
use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// CAP-435: Memory-Mapped Ring-Buffer IPC Between `nexus-proxy`, `nexus-runtime`, and `mcp-gateway` (one runtime router answers a Rust client, the proxy's catalog fetch and a Node mcp-gateway process over shared-memory rings, with the runtime's own auth middleware still applying).
#[test]
fn cap435_ring_ipc_between_proxy_runtime_and_mcp_gateway() {
    // A multi-thread runtime is built by hand so the evidence script sees a plain `#[test]`.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(cap435_body());
}

async fn cap435_body() {
    let base = std::env::temp_dir().join(format!("nexus-cap435-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    make_ring_dir(&base).unwrap();
    let models = base.join("models");
    std::fs::create_dir_all(&models).unwrap();
    // A model file so `/api/tags` has something to list (opening it fails closed; listing still names it).
    std::fs::write(
        models.join("ring-test-model.gguf"),
        b"GGUF-not-a-real-model",
    )
    .unwrap();
    let ring_dir = base.join("rings");

    let mut state = RuntimeAppState::new(&models, Some(1024));
    state.management_token = Some("ring-test-token".to_string());
    let state = Arc::new(state);
    let router = build_router(state);
    let server = nexus_runtime::ipc_ring_server::serve_router(
        &ring_dir,
        router,
        tokio::runtime::Handle::current(),
    )
    .unwrap();

    // 1. Rust client: catalog over the ring.
    let rd = ring_dir.clone();
    let (tags, mgmt, mgmt_ok, abs, post_other) = tokio::task::spawn_blocking(move || {
        let mut c = RingClient::connect(&rd, "rust-client").unwrap();
        let mut call = |m: &str, p: &str, h: Value| -> Value {
            let msg =
                serde_json::json!({"method": m, "path": p, "headers": h, "body": "{}"}).to_string();
            let out = c
                .call(msg.as_bytes(), Duration::from_secs(10))
                .unwrap()
                .expect("ring answer");
            serde_json::from_slice(&out).unwrap()
        };
        let none = || serde_json::json!({});
        (
            call("GET", "/api/tags", none()),
            call("POST", "/v1/nexus/growth/limits", none()),
            call(
                "GET",
                "/v1/nexus/growth/limits",
                serde_json::json!({"Authorization": "Bearer ring-test-token"}),
            ),
            call("GET", "http://evil.example/api/tags", none()),
            call("DELETE", "/api/tags", none()),
        )
    })
    .await
    .unwrap();
    assert_eq!(tags["status"], 200, "{tags}");
    assert!(
        tags["body"].as_str().unwrap().contains("ring-test-model"),
        "the catalog names the model: {tags}"
    );
    assert!(
        matches!(mgmt["status"].as_u64(), Some(401 | 403)),
        "management route still needs the token over the ring: {mgmt}"
    );
    assert_eq!(
        mgmt_ok["status"], 200,
        "the same route answers with the token (headers are forwarded): {mgmt_ok}"
    );
    assert_eq!(
        abs["status"], 400,
        "absolute URLs are refused before any route runs"
    );
    assert_eq!(post_other["status"], 400, "only GET and POST are served");

    // 2. The proxy's own catalog fetch: the HTTP runtime URL is unreachable, so only the ring can answer.
    std::env::set_var("NEXUS_RUNTIME_RING_DIR", &ring_dir);
    let cfg = nexus_proxy::ProxyConfig {
        mock_ollama: true,
        runtime_url: Some("http://127.0.0.1:9".into()),
        ..nexus_proxy::ProxyConfig::default()
    };
    let st = nexus_proxy::AppState {
        config: cfg,
        store: Arc::new(nexus_store::NexusStore::open_in_memory().unwrap()),
        airlock: Arc::new(nexus_airlock::Airlock::with_threshold(4096)),
        cache: Arc::new(nexus_proxy::ToolCache::new()),
        failure_memory: Arc::new(nexus_proxy::FailureMemory::new()),
        verifier: Arc::new(nexus_proxy::Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: None,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    };
    let served_before = server.served();
    let models_via_ring = nexus_proxy::upstream::runtime_models(&st).await;
    std::env::remove_var("NEXUS_RUNTIME_RING_DIR");
    assert!(
        models_via_ring.iter().any(|m| m["name"]
            .as_str()
            .is_some_and(|n| n.contains("ring-test-model"))),
        "proxy got the catalog over the ring: {models_via_ring:?}"
    );
    assert!(
        server.served() > served_before,
        "the ring served the proxy's request"
    );

    // 3. A separate Node.js process (the mcp-gateway client).
    let probe = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/mcp-gateway/tests/ring_probe.ts");
    let (rd, probe2) = (ring_dir.clone(), probe.clone());
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg(&probe2)
            .arg(&rd)
            .output()
            .expect("node must be installed for the mcp-gateway side")
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "node probe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = String::from_utf8_lossy(&out.stdout);
    let j: Value = serde_json::from_str(line.lines().last().unwrap()).unwrap();
    assert_eq!(j["tags_status"], 200);
    assert!(
        j["tags_body"].as_str().unwrap().contains("ring-test-model"),
        "node saw the catalog: {j}"
    );
    assert!(matches!(j["mgmt_status"].as_u64(), Some(401 | 403)));
    assert_eq!(j["abs_status"], 400);
    eprintln!("CAP-435 measured: node mcp-gateway ring round trip p50 {} us, p99 {} us (200 calls, /api/tags)", j["p50_us"], j["p99_us"]);

    drop(server);
    let _ = std::fs::remove_dir_all(&base);
}
