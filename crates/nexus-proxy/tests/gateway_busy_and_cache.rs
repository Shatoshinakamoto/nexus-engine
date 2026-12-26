// =============================================================================
// File: crates/nexus-proxy/tests/gateway_busy_and_cache.rs
// Purpose: Calls through an MCP gateway on POST /nexus/tools/execute:
//          - a gateway that did not run the call (HTTP 503: its list of approvals is full, or it is busy) does not
//            teach failure memory anything, so the same call works as soon as there is room again;
//          - a tool that really failed (HTTP 502) is still remembered;
//          - the answer of a readonly call is reused, and a call that changes something ends the reuse.
// Inputs: a small gateway inside the test, on a free loopback port, that answers as the test says.
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
//           Loopback only (NIST SC-7). The answer to the caller holds no text of the gateway (CWE-209).
//           Settings are process-wide, so there is one test function.
// =============================================================================
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::{routing::post, Json, Router};
use nexus_airlock::Airlock;
use nexus_proxy::server::McpGatewayConfig;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::{NexusStore, ToolCard};
use serde_json::{json, Value};

/// The status the gateway answers with next, and how many calls it got.
static STATUS: AtomicU16 = AtomicU16::new(200);
static CALLS: AtomicUsize = AtomicUsize::new(0);

fn card(tool: &str, level: &str) -> ToolCard {
    ToolCard {
        id: format!("srv:{tool}"),
        server_name: "srv".into(),
        tool_name: tool.into(),
        capability_tags: "t".into(),
        one_line_purpose: "p".into(),
        compact_signature: format!("{tool}()"),
        full_schema_json: r#"{"type":"object"}"#.into(),
        side_effect_level: level.into(),
        embedding: None,
    }
}

/// Starts `app` on a free port of this computer and returns its address.
async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

/// Sends one tool call; the gateway answers it with `gateway_status`. Returns the proxy's status and answer.
async fn call(base: &str, tool: &str, args: Value, gateway_status: u16) -> (u16, Value) {
    STATUS.store(gateway_status, Ordering::SeqCst);
    let r = nexus_tls::http_client()
        .post(format!("{base}/nexus/tools/execute"))
        .json(&json!({"tool_name": tool, "args": args, "session_id": "busy"}))
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap())
}

#[tokio::test]
async fn a_busy_gateway_is_no_tool_failure_and_a_write_ends_reuse() {
    std::env::set_var("NEXUS_ALLOW_WRITE_TOOLS", "srv:put");
    let answer = post(|| async {
        CALLS.fetch_add(1, Ordering::SeqCst);
        let status = StatusCode::from_u16(STATUS.load(Ordering::SeqCst)).unwrap();
        let body = match status.as_u16() {
            200 => json!({"result": "the answer"}),
            _ => json!({"error": "marker of the gateway"}),
        };
        (status, Json(body))
    });
    let gateway = serve(Router::new().route("/v1/tools/call", answer)).await;
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    store
        .upsert_tool_cards(&[card("read", "readonly"), card("put", "write")])
        .unwrap();
    let base = serve(build_router(AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store,
        airlock: Arc::new(Airlock::with_threshold(250)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::new()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: Some(McpGatewayConfig {
            base_url: gateway.parse().unwrap(),
            token: "t".repeat(32),
        }),
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    }))
    .await;

    // No room: an error that says that nothing ran, in our own words. The same call then runs.
    let (status, v) = call(&base, "srv:put", json!({"a": 1}), 503).await;
    assert_eq!(status, 502, "{v}");
    let text = v.to_string();
    assert!(
        text.contains("did not run the call") && !text.contains("marker of the gateway"),
        "{text}"
    );
    let (status, v) = call(&base, "srv:put", json!({"a": 1}), 200).await;
    assert_eq!((status, &v["success"]), (200, &json!(true)), "{v}");

    // A tool that failed is remembered: the second call does not reach the gateway.
    assert_eq!(call(&base, "srv:put", json!({"a": 2}), 502).await.0, 502);
    let before = CALLS.load(Ordering::SeqCst);
    let (_, v) = call(&base, "srv:put", json!({"a": 2}), 200).await;
    assert_eq!(v["success"], false, "{v}");
    assert_eq!(CALLS.load(Ordering::SeqCst), before);

    // The same readonly call is answered from the store, until a call that changes something was sent.
    let read = json!({"path": "a.txt"});
    let (_, v) = call(&base, "srv:read", read.clone(), 200).await;
    assert_eq!(
        (&v["success"], &v["cache_hit"]),
        (&json!(true), &json!(false)),
        "{v}"
    );
    let (_, v) = call(&base, "srv:read", read.clone(), 200).await;
    assert_eq!(v["cache_hit"], true, "{v}");
    call(&base, "srv:put", json!({"a": 3}), 200).await;
    let (_, v) = call(&base, "srv:read", read, 200).await;
    assert_eq!(
        (&v["success"], &v["cache_hit"]),
        (&json!(true), &json!(false)),
        "{v}"
    );
}
