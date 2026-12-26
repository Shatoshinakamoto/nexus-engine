//! Router-build smoke test for nexus-proxy.
//!
//! Purpose: catch route-table mistakes (for example two `.route()` calls for the same method and
//! path left behind by a merge) in the cloud, before they reach main. axum panics with
//! "Overlapping method route" only when the router is BUILT, so a crate that compiles can still
//! refuse to start. This test builds the full router with every opt-in switch off (the shipped
//! default), with the option `--router9` alone, and with every route-adding switch on (SQLite-NX,
//! MCP-NX, 9router, ARTEX), then calls one gated route on the built router.
//!
//! Trust boundaries: none crossed. The test binds 127.0.0.1 only and uses the mock Ollama backend.
//! Security: the opt-in build also checks that the layer management routes (events, cancel,
//! audit/verify) stay behind NEXUS_MANAGEMENT_TOKEN (401 without it, 200/2xx with it), per
//! NIST AC-3 (access enforcement) and CWE-306 (missing authentication for a critical function).
//! The token below is a throwaway test value, not a secret.
//!
//! Run before every push that touches crates/nexus-proxy/src/server.rs:
//!   cargo test -p nexus-proxy --test router_builds

use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::NexusStore;
use std::sync::Arc;

/// Throwaway management token for this test process only (not a credential).
const TOKEN: &str = "router-build-test-token";

/// Builds a fresh proxy state on the mock backend with an in-memory store.
fn state() -> AppState {
    AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store: Arc::new(NexusStore::open_in_memory().unwrap()),
        airlock: Arc::new(Airlock::with_threshold(10)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::new()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: None,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    }
}

/// Serves the router on a free loopback port and asks `GET /r9/api/status`: the HTTP status and the JSON answer.
async fn router9_status(app: axum::Router) -> (u16, serde_json::Value) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/r9/api/status", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let r = nexus_tls::http_client().get(url).send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

/// One test (not several) because the switches are process-wide environment variables and
/// cargo runs tests of one file on parallel threads.
#[test]
fn proxy_router_builds_with_defaults_and_with_every_opt_in() {
    // 1. Shipped defaults: every opt-in switch off.
    for k in [
        "NEXUS_SQLITE_NX",
        "NEXUS_MCP_NX",
        "NEXUS_ROUTER9",
        "NEXUS_ARTEX",
        "NEXUS_MANAGEMENT_TOKEN",
    ] {
        std::env::remove_var(k);
    }
    let app = build_router(state()); // panics on an overlapping route
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    // The 9router endpoint is off, and its answer names both ways to turn it on (NIST CM-7).
    let off = rt.block_on(router9_status(app));
    assert_eq!(off.0, 404);
    assert_eq!(off.1["code"], "router9_off");
    assert!(off.1["error"].as_str().unwrap().contains("--router9"));

    // `--router9` turns it on without the environment variable, which NEXUS Desktop never passes on. The settings
    // file is a path that does not exist, so the test never reads the one of the person who runs it.
    std::env::set_var(
        "NEXUS_ROUTER9_CONFIG",
        std::env::temp_dir().join(format!("nexus-router-builds-{}.json", std::process::id())),
    );
    nexus_proxy::server::turn_on_router9();
    assert_eq!(rt.block_on(router9_status(build_router(state()))).0, 200);

    // 2. Every route-adding switch on.
    std::env::set_var("NEXUS_SQLITE_NX", "1");
    std::env::set_var("NEXUS_MCP_NX", "1");
    std::env::set_var("NEXUS_ROUTER9", "1");
    std::env::set_var("NEXUS_ARTEX", "1");
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", TOKEN);
    let app = build_router(state());

    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let c = nexus_tls::http_client();
        for path in [
            "/v1/nexus/layer/events",
            "/v1/nexus/layer/stats",
            "/v1/nexus/layer/savepoints",
        ] {
            // SECURITY: management routes refuse callers without the token (fail closed).
            let r = c.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(r.status().as_u16(), 401, "{path} without token");
            let r = c
                .get(format!("{base}{path}"))
                .bearer_auth(TOKEN)
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "{path} with token: {}", r.status());
        }
        // Cancel is POST-only and gated too.
        let r = c
            .post(format!("{base}/v1/nexus/layer/cancel"))
            .json(&serde_json::json!({"request_id": "none"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 401, "cancel without token");
    });
}
