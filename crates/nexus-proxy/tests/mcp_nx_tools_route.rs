// =============================================================================
// File: crates/nexus-proxy/tests/mcp_nx_tools_route.rs
// Purpose: Tests the opt-in read-only GET /v1/nexus/mcp/tools route (P2P-AI-IDE HX-17).
// Scope:   loopback server on a random port, in-memory store, no network beyond loopback.
// Security: checks off-by-default (404), management token (401), foreign Origin (403),
//           allow-listed filters (400), and that no embedding/tag/signature field leaks.
// One #[test] sets env vars, so everything lives in one test (env is process-global).
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::{NexusStore, ToolCard};
use serde_json::Value;
use std::sync::Arc;

fn card(server: &str, tool: &str, level: &str) -> ToolCard {
    ToolCard {
        id: format!("{server}:{tool}"),
        server_name: server.into(),
        tool_name: tool.into(),
        capability_tags: "secret-tag".into(),
        one_line_purpose: format!("{tool} purpose"),
        compact_signature: format!("{tool}()"),
        full_schema_json: r#"{"type":"object","properties":{"path":{"type":"string"}}}"#.into(),
        side_effect_level: level.into(),
        embedding: Some(vec![0.5, 0.25]),
    }
}

#[tokio::test]
async fn mcp_tools_route_is_opt_in_gated_and_read_only() {
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    store
        .upsert_tool_cards(&[
            card("fs", "read_file", "readonly"),
            card("fs", "write_file", "write"),
            card("git", "reset", "destructive"),
        ])
        .unwrap();
    let state = AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store,
        airlock: Arc::new(Airlock::with_threshold(10)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::new()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: None,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = build_router(state);
    let srv = tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let url = format!("{base}/v1/nexus/mcp/tools");

    std::env::remove_var("NEXUS_MCP_NX");
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    let r = c.get(&url).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "mcp_nx_off");

    std::env::set_var("NEXUS_MCP_NX", "1");
    let v: Value = c.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["count"], 3);
    assert_eq!(v["read_only"], true);
    let body = v.to_string();
    assert!(!body.contains("secret-tag") && !body.contains("embedding") && !body.contains("0.25"));
    assert_eq!(v["tools"][0]["id"], "fs:read_file");
    assert_eq!(v["tools"][0]["read_only"], true);
    assert_eq!(v["tools"][1]["class"], "write");
    assert_eq!(
        v["tools"][0]["input_schema"]["properties"]["path"]["type"],
        "string"
    );

    let v: Value = c
        .get(&url)
        .query(&[("server", "git")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["count"], 1);
    let v: Value = c
        .get(&url)
        .query(&[("class", "readonly")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["count"], 1);
    assert_eq!(
        c.get(&url)
            .query(&[("class", "bogus")])
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    let r = c
        .get(&url)
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", "mcp-nx-test-token");
    assert_eq!(c.get(&url).send().await.unwrap().status().as_u16(), 401);
    assert_eq!(
        c.get(&url)
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        c.get(&url)
            .bearer_auth("mcp-nx-test-token")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // POST is not routed (read-only surface).
    assert!(
        c.post(&url)
            .bearer_auth("mcp-nx-test-token")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
            >= 400
    );
    std::env::remove_var("NEXUS_MCP_NX");
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    srv.abort();
}
