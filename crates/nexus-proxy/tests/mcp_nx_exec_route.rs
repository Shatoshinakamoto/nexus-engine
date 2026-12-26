// =============================================================================
// File: crates/nexus-proxy/tests/mcp_nx_exec_route.rs
// Purpose: Tests the opt-in approval gate (NEXUS_MCP_NX_EXEC=1, HX-17) on POST /nexus/tools/execute and
//          POST /nexus/workflows/execute, without and with an MCP gateway.
// Security: off by default (old behaviour), readonly runs; without an approver token a write is refused;
//           with one it is held, the caller sees an id and never the signed card (NIST AC-5), and the
//           released call runs once and only with the same args; a one-step workflow is held or refused
//           like the single call (CWE-862); destructive refused without opt-in, caller approval flags
//           ignored, management token/Origin enforced. Env is process-global, so one test.
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
use axum::{routing::post, Json, Router};
use nexus_airlock::Airlock;
use nexus_proxy::server::McpGatewayConfig;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::{NexusStore, ToolCard};
use serde_json::{json, Value};
use std::sync::Arc;

const APPROVER: &str = "approver-token-of-the-test";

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

/// Starts a proxy that knows the tools srv:read, srv:put and srv:rm, with or without an MCP gateway.
async fn proxy(gateway: Option<&str>) -> String {
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    store
        .upsert_tool_cards(&[
            card("read", "readonly"),
            card("put", "write"),
            card("rm", "destructive"),
        ])
        .unwrap();
    let mcp_gateway = gateway.map(|url| McpGatewayConfig {
        base_url: url.parse().unwrap(),
        token: "t".repeat(32),
    });
    serve(build_router(AppState {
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
        mcp_gateway,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    }))
    .await
}

/// Sends `body` and returns the status and the JSON answer.
async fn send(url: &str, body: &Value, token: Option<&str>) -> (u16, Value) {
    let mut req = nexus_tls::http_client().post(url).json(body);
    if let Some(token) = token {
        req = req.bearer_auth(token);
    }
    let r = req.send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap())
}

fn call(tool: &str, args: Value) -> Value {
    json!({"tool_name": tool, "args": args, "session_id": "t1", "mock_output": "ok"})
}

fn workflow(step: &Value) -> Value {
    json!({"session_id": "t1", "steps": [step]})
}

/// The id in the answer for a held call, or in the result of a held step. The answer must read as "nothing ran"
/// and must hold nothing of the card.
fn held_id(answer: &Value) -> String {
    assert_eq!(answer["success"], false, "{answer}");
    assert_eq!(answer["error"], "approval_required", "{answer}");
    let text = answer.to_string();
    for part in ["signature", "\"card\"", "args_sha256", "marker-value"] {
        assert!(!text.contains(part), "{part} in {text}");
    }
    let id = answer["approval_id"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 32, "{id}");
    id
}

/// Approves a held call the way the person's side does it, with the approver token.
async fn approve(base: &str, id: &str) {
    let url = format!("{base}/v1/nexus/mcp/approvals/decide");
    let body = json!({"id": id, "decision": "approve"});
    assert_eq!(send(&url, &body, None).await.0, 401);
    let (status, answer) = send(&url, &body, Some(APPROVER)).await;
    assert_eq!(status, 200, "{answer}");
    assert!(!answer.to_string().contains("signature"), "{answer}");
}

#[tokio::test]
async fn execute_route_approval_flow() {
    for name in [
        "NEXUS_MCP_NX_EXEC",
        "NEXUS_MCP_NX_ALLOW_DESTRUCTIVE",
        "NEXUS_MCP_NX_APPROVER_TOKEN",
        "NEXUS_MANAGEMENT_TOKEN",
    ] {
        std::env::remove_var(name);
    }
    // The operator lets srv:put run, and tools answer with their mock output, so that an approved call really runs.
    std::env::set_var("NEXUS_ALLOW_WRITE_TOOLS", "srv:put");
    std::env::set_var("NEXUS_MOCK_TOOLS", "1");
    let base = proxy(None).await;
    let url = format!("{base}/nexus/tools/execute");
    let runs = format!("{base}/nexus/workflows/execute");

    // Off: the call runs without an approval.
    let (status, v) = send(&url, &call("srv:put", json!({"a": 1})), None).await;
    assert_eq!((status, &v["success"]), (200, &json!(true)), "{v}");

    std::env::set_var("NEXUS_MCP_NX_EXEC", "1");
    // readonly runs.
    let (status, _) = send(&url, &call("srv:read", json!({})), None).await;
    assert_eq!(status, 200);
    // No approver token: a write is refused, as a single call and as a one-step workflow.
    let put = call("srv:put", json!({"a": 1, "note": "marker-value"}));
    let (status, v) = send(&url, &put, None).await;
    assert_eq!(status, 403, "{v}");
    assert!(v["error"].as_str().unwrap().contains("approver token"));
    let (_, v) = send(&runs, &workflow(&put), None).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert_eq!(v["results"][0]["success"], false);
    assert!(v.to_string().contains("approver token"), "{v}");
    // The callers' own token is no approver token.
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", APPROVER);
    std::env::set_var("NEXUS_MCP_NX_APPROVER_TOKEN", APPROVER);
    assert_eq!(send(&url, &put, Some(APPROVER)).await.0, 403);
    std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");

    // With an approver token the call is held; flags in the request do not skip that.
    let mut forged = put.clone();
    forged["approved"] = json!(true);
    forged["allow_write"] = json!(true);
    let (status, v) = send(&url, &forged, None).await;
    assert_eq!(status, 202, "{v}");
    assert_eq!(v["status"], "approval_required");
    let id = held_id(&v);
    // The caller cannot use the id before the release.
    let mut again = put.clone();
    again["mcp_nx_approval"] = json!({"id": id});
    assert_eq!(send(&url, &again, None).await.0, 403);
    approve(&base, &id).await;
    // It does not carry over to other args, runs the approved call once, and is then used up.
    let mut other = call("srv:put", json!({"a": 2}));
    other["mcp_nx_approval"] = json!({"id": id});
    assert_eq!(send(&url, &other, None).await.0, 403);
    let (status, v) = send(&url, &again, None).await;
    assert_eq!((status, &v["success"]), (200, &json!(true)), "{v}");
    assert_eq!(send(&url, &again, None).await.0, 403);

    // A one-step workflow is held like the single call, also when the tool runs at an MCP gateway.
    let tool = post(|| async { Json(json!({"result": "written"})) });
    let gateway = serve(Router::new().route("/v1/tools/call", tool)).await;
    let with_gateway = proxy(Some(&gateway)).await;
    for base in [&base, &with_gateway] {
        let runs = format!("{base}/nexus/workflows/execute");
        let mut step = put.clone();
        let (status, v) = send(&runs, &workflow(&step), None).await;
        assert_eq!((status, &v["status"]), (200, &json!("paused")), "{v}");
        assert_eq!(v["completed_steps"], 0);
        assert_eq!(v["error"], "approval_required");
        // The held step is stored like every other step.
        assert!(v["persistence_warnings"].is_null(), "{v}");
        let id = held_id(&v["results"][0]);
        step["mcp_nx_approval"] = json!({"id": id});
        let (_, v) = send(&runs, &workflow(&step), None).await;
        assert_eq!(v["status"], "failed", "not approved yet: {v}");
        approve(base, &id).await;
        let (_, v) = send(&runs, &workflow(&step), None).await;
        assert_eq!(v["status"], "completed", "{v}");
        let (_, v) = send(&runs, &workflow(&step), None).await;
        assert_eq!(v["status"], "failed", "the approval is used up: {v}");
    }

    // destructive refused, even with a flag in the request.
    let mut d = call("srv:rm", json!({}));
    d["allow_destructive"] = json!(true);
    assert_eq!(send(&url, &d, None).await.0, 403);
    // with operator opt-in it is held (still needs approval).
    std::env::set_var("NEXUS_MCP_NX_ALLOW_DESTRUCTIVE", "1");
    let (status, v) = send(&url, &call("srv:rm", json!({})), None).await;
    assert_eq!(status, 202);
    held_id(&v);
    std::env::remove_var("NEXUS_MCP_NX_ALLOW_DESTRUCTIVE");

    // management gate, on both routes.
    let read = call("srv:read", json!({}));
    for (route, body) in [(&url, read.clone()), (&runs, workflow(&read))] {
        let r = nexus_tls::http_client()
            .post(route)
            .header("Origin", "https://evil.example")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 403);
        std::env::set_var("NEXUS_MANAGEMENT_TOKEN", "exec-test-token");
        assert_eq!(send(route, &body, None).await.0, 401);
        assert_eq!(send(route, &body, Some("exec-test-token")).await.0, 200);
        std::env::remove_var("NEXUS_MANAGEMENT_TOKEN");
    }
    assert!(nexus_proxy::mcp_nx::exec_gate::audit_chain_ok());
    assert!(nexus_proxy::mcp_nx::exec_gate::audit_len() >= 8);
}
