// =============================================================================
// File: crates/nexus-proxy/tests/mcp_nx_exec_route.rs
// Purpose: Tests opt-in per-call approval on POST /nexus/tools/execute (NEXUS_MCP_NX_EXEC=1, HX-17).
// Security: off by default (old behaviour), readonly runs, write needs a signed one-shot card bound
//           to the args, destructive refused without opt-in, caller approval flags ignored,
//           management token/Origin enforced. Env is process-global, so one test.
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::{NexusStore, ToolCard};
use serde_json::{json, Value};
use std::sync::Arc;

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

#[tokio::test]
async fn execute_route_approval_flow() {
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    store
        .upsert_tool_cards(&[
            card("read", "readonly"),
            card("put", "write"),
            card("rm", "destructive"),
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
    let url = format!("http://{}/nexus/tools/execute", l.local_addr().unwrap());
    let app = build_router(state);
    let srv = tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let c = nexus_tls::http_client();
    std::env::remove_var("NEXUS_MCP_NX_EXEC");
    std::env::remove_var("NEXUS_MCP_NX_ALLOW_DESTRUCTIVE");
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    let call = |tool: &str, args: Value| json!({"tool_name": tool, "args": args, "session_id": "t1", "mock_output": "ok"});

    // Off: no approval card is ever returned.
    let r = c
        .post(&url)
        .json(&call("srv:put", json!({"a": 1})))
        .send()
        .await
        .unwrap();
    assert_ne!(r.status().as_u16(), 202);

    std::env::set_var("NEXUS_MCP_NX_EXEC", "1");
    // readonly runs.
    let r = c
        .post(&url)
        .json(&call("srv:read", json!({})))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // caller-supplied flags do not skip approval for a write tool.
    let mut forged = call("srv:put", json!({"a": 1}));
    forged["approved"] = json!(true);
    forged["allow_write"] = json!(true);
    let r = c.post(&url).json(&forged).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["status"], "approval_required");
    let cardj = v["card"].clone();
    assert!(cardj["signature"].as_str().unwrap().len() >= 64);
    // approving with the card + same args runs; replay is refused.
    let mut again = call("srv:put", json!({"a": 1}));
    again["mcp_nx_approval"] = cardj.clone();
    assert_eq!(
        c.post(&url)
            .json(&again)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        c.post(&url)
            .json(&again)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    // a card does not transfer to different args.
    let v: Value = c
        .post(&url)
        .json(&call("srv:put", json!({"a": 2})))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut other = call("srv:put", json!({"a": 3}));
    other["mcp_nx_approval"] = v["card"].clone();
    assert_eq!(
        c.post(&url)
            .json(&other)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    // destructive refused, even with a flag in the request.
    let mut d = call("srv:rm", json!({}));
    d["allow_destructive"] = json!(true);
    assert_eq!(
        c.post(&url)
            .json(&d)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    // with operator opt-in it gets a card (still needs approval).
    std::env::set_var("NEXUS_MCP_NX_ALLOW_DESTRUCTIVE", "1");
    assert_eq!(
        c.post(&url)
            .json(&call("srv:rm", json!({})))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        202
    );
    std::env::remove_var("NEXUS_MCP_NX_ALLOW_DESTRUCTIVE");
    // management gate.
    assert_eq!(
        c.post(&url)
            .header("Origin", "https://evil.example")
            .json(&call("srv:read", json!({})))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", "exec-test-token");
    assert_eq!(
        c.post(&url)
            .json(&call("srv:read", json!({})))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        c.post(&url)
            .bearer_auth("exec-test-token")
            .json(&call("srv:read", json!({})))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    std::env::remove_var("NEXUS_MCP_NX_EXEC");
    assert!(nexus_proxy::mcp_nx::exec_gate::audit_chain_ok());
    assert!(nexus_proxy::mcp_nx::exec_gate::audit_len() >= 8);
    srv.abort();
}
