// =============================================================================
// File: crates/nexus-runtime/tests/tool_share_flow.rs
// Purpose: End-to-end flow of the Phase 10 tool share connector (src/tool_share_connector.rs) against two local
//          stand-ins: a P2P-AI gateway speaking the N6 share routes (create, long-poll calls, answer, delete) and a
//          NEXUS MCP gateway (/v1/tools, /v1/tools/call). The real P2P-AI gateway is used by
//          scripts/p2p-desktop-gateway-e2e.py for create/list/stop; calls need an agent run with a model, so the
//          call path is checked here.
// Security controls exercised: read-only call runs without asking; a write call waits for the owner and runs only
//          after approval; a declined call is answered `denied` and never reaches the MCP gateway; a call for a tool
//          outside the share is refused without reaching it (CWE-639); a result carrying a credential is withheld
//          (CWE-798); levels come from the local MCP gateway, not the request; stop deletes the share.
// Dependencies: tokio, axum, reqwest, serde_json (already used by the runtime tests).
// =============================================================================

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

/// Dummy tokens, not real secrets.
const MCP_TOKEN: &str = "dummy-mcp-gateway-token-not-a-secret-0123456789";
const API_KEY: &str = "dummy-user-api-key-not-a-secret-01234";
const SHARE: &str = "shr_00112233445566aa";

#[derive(Default)]
struct Mock {
    queue: Vec<Value>,
    answers: Vec<(String, Value)>,
    created: Vec<Value>,
    deleted: bool,
    mcp_calls: Vec<Value>,
    auth_ok: bool,
}

type M = Arc<Mutex<Mock>>;

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

fn gateway(m: M) -> Router {
    Router::new()
        .route(
            "/v1/tool-shares",
            post(|State(m): State<M>, headers: axum::http::HeaderMap, Json(b): Json<Value>| async move {
                let mut g = m.lock().unwrap();
                g.auth_ok = headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {API_KEY}"));
                g.created.push(b);
                (axum::http::StatusCode::CREATED, Json(json!({ "id": SHARE, "expires_at": 4_000_000_000_i64 })))
            }),
        )
        .route(
            "/v1/tool-shares/:id/calls",
            get(|State(m): State<M>| async move {
                let next = {
                    let mut g = m.lock().unwrap();
                    if g.queue.is_empty() { None } else { Some(g.queue.remove(0)) }
                };
                match next {
                    Some(c) => Json(json!({ "object": "list", "data": [c] })),
                    None => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Json(json!({ "object": "list", "data": [] }))
                    }
                }
            }),
        )
        .route(
            "/v1/tool-shares/:id/calls/:call",
            post(|State(m): State<M>, Path((_id, call)): Path<(String, String)>, Json(b): Json<Value>| async move {
                m.lock().unwrap().answers.push((call, b));
                Json(json!({ "state": "answered" }))
            }),
        )
        .route(
            "/v1/tool-shares/:id",
            delete(|State(m): State<M>| async move {
                m.lock().unwrap().deleted = true;
                Json(json!({ "state": "stopped" }))
            }),
        )
        .with_state(m)
}

fn mcp(m: M) -> Router {
    Router::new()
        .route(
            "/v1/tools",
            get(|| async {
                let card = |s: &str, t: &str, l: &str| json!({ "server_name": s, "tool_name": t, "side_effect_level": l,
                    "one_line_purpose": format!("{t} on {s}"), "full_schema_json": "{\"type\":\"object\"}", "runs_in": "container" });
                Json(json!({ "tools": [card("notes", "find", "readonly"), card("notes", "save", "write"),
                    card("notes", "leak", "readonly"), card("Bad-Server", "x", "readonly")] }))
            }),
        )
        .route(
            "/v1/tools/call",
            post(|State(m): State<M>, Json(b): Json<Value>| async move {
                m.lock().unwrap().mcp_calls.push(b.clone());
                let text = if b["tool"] == "leak" { "key=sk-AAAABBBBCCCCDDDDEEEEFFFF".to_string() } else { format!("ran {}", b["tool"]) };
                Json(json!({ "result": { "content": [{ "type": "text", "text": text }] } }))
            }),
        )
        .with_state(m)
}

fn call(id: &str, tool: &str, ask_owner: bool) -> Value {
    json!({ "id": id, "tool": tool, "level": "readonly", "arguments": { "q": "x" },
        "arguments_sha256": "ab".repeat(32), "run_id": "run_1", "caller_key_id": "key_1", "ask_owner": ask_owner })
}

async fn wait_for(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn share_runs_readonly_calls_asks_for_write_calls_and_refuses_the_rest() {
    let m: M = Arc::new(Mutex::new(Mock::default()));
    let gw = serve(gateway(m.clone())).await;
    let mcp_base = serve(mcp(m.clone())).await;
    std::env::set_var("NEXUS_MCP_GATEWAY_URL", &mcp_base);
    std::env::set_var("NEXUS_MCP_GATEWAY_TOKEN", MCP_TOKEN);

    let dir = std::env::temp_dir().join(format!("nexus-toolshare-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let app = build_router(Arc::new(RuntimeAppState::new(&dir, Some(512))));
    let rt = serve(app).await;
    let c = nexus_tls::http_client_builder().no_proxy().build().unwrap();
    let url = |p: &str| format!("{rt}/v1/nexus/p2p/control/tool-share{p}");

    // Off by default.
    assert_eq!(c.get(url("")).send().await.unwrap().status().as_u16(), 404);
    nexus_runtime::p2p_control::enable();

    // Local tools: names P2P-AI cannot carry are listed but not shareable.
    let v: Value = c
        .get(url("/local-tools"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = v["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
    assert_eq!(
        tools.iter().find(|t| t["server"] == "Bad-Server").unwrap()["shareable"],
        false
    );

    // Refusals before anything is sent: remote http, unknown field (a caller-chosen level), unshareable tool.
    let start = |gw_url: &str, tools: Value| json!({ "gateway_url": gw_url, "api_key": API_KEY, "project_id": "proj_1", "name": "ann", "tools": tools });
    let r = c
        .post(url("/start"))
        .json(&start(
            "http://gw.example.org",
            json!([{ "server": "notes", "tool": "find" }]),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c
        .post(url("/start"))
        .json(
            &json!({ "gateway_url": gw, "api_key": API_KEY, "project_id": "p", "name": "ann",
        "tools": [{ "server": "notes", "tool": "find", "level": "readonly" }] }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c
        .post(url("/start"))
        .json(&start(
            &gw,
            json!([{ "server": "Bad-Server", "tool": "x" }]),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert!(m.lock().unwrap().created.is_empty());

    // Start: levels and schemas come from the MCP gateway; the key is sent as a bearer token and never returned.
    {
        let mut g = m.lock().unwrap();
        g.queue
            .push(call("shc_00000000000000a1", "notes.find", false));
        g.queue
            .push(call("shc_00000000000000a2", "notes.save", false));
        g.queue
            .push(call("shc_00000000000000a3", "shell.run", false));
        g.queue
            .push(call("shc_00000000000000a4", "notes.find", true));
        g.queue
            .push(call("shc_00000000000000a5", "notes.leak", false));
    }
    let r = c.post(url("/start")).json(&start(&gw, json!([{ "server": "notes", "tool": "find" }, { "server": "notes", "tool": "save" }, { "server": "notes", "tool": "leak" }]))).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let text = r.text().await.unwrap();
    assert!(!text.contains(API_KEY));
    {
        let g = m.lock().unwrap();
        assert!(g.auth_ok);
        let tools = g.created[0]["tools"].as_array().unwrap();
        assert_eq!(tools[1]["level"], "write");
        assert_eq!(g.created[0]["runs_in"], "container");
        assert_eq!(tools[0]["parameters"], json!({ "type": "object" }));
    }

    // The read-only call runs at once; the out-of-share call and the leaking result are refused.
    let answered = |id: &str| {
        m.lock()
            .unwrap()
            .answers
            .iter()
            .find(|(c, _)| c == id)
            .map(|(_, b)| b.clone())
    };
    assert!(wait_for(|| answered("shc_00000000000000a1").is_some()).await);
    assert!(answered("shc_00000000000000a1").unwrap()["result"]
        .as_str()
        .unwrap()
        .contains("ran"));
    assert!(wait_for(|| answered("shc_00000000000000a3").is_some()).await);
    assert_eq!(answered("shc_00000000000000a3").unwrap()["is_error"], true);
    assert!(wait_for(|| answered("shc_00000000000000a5").is_some()).await);
    let leak = answered("shc_00000000000000a5").unwrap();
    assert_eq!(leak["is_error"], true);
    assert!(!leak.to_string().contains("AAAA"));

    // The write call and the ask_owner call wait for the owner.
    let status = || async {
        c.get(url(""))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let mut pending = Vec::new();
    for _ in 0..100 {
        pending = status().await["pending"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if pending.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert!(answered("shc_00000000000000a2").is_none());
    let r = c
        .post(url("/decide"))
        .json(&json!({ "call_id": "shc_00000000000000a2", "approve": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = c
        .post(url("/decide"))
        .json(&json!({ "call_id": "shc_00000000000000a4", "approve": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(
        wait_for(|| answered("shc_00000000000000a2").is_some()
            && answered("shc_00000000000000a4").is_some())
        .await
    );
    assert!(answered("shc_00000000000000a2").unwrap()["result"]
        .as_str()
        .unwrap()
        .contains("save"));
    assert_eq!(answered("shc_00000000000000a4").unwrap()["denied"], true);
    {
        let g = m.lock().unwrap();
        // find (a1), save (a2), leak (a5) ran; shell.run (a3) and the declined a4 never reached the MCP gateway.
        assert_eq!(g.mcp_calls.len(), 3, "{:?}", g.mcp_calls);
        assert!(!g.mcp_calls.iter().any(|b| b["server"] == "shell"));
    }
    let s = status().await;
    assert!(s["history"].as_array().unwrap().len() >= 5);
    assert!(!s.to_string().contains(API_KEY));

    // Stop: the loop ends after its poll and deletes the share.
    let r = c
        .post(url("/stop"))
        .json(&json!({ "id": SHARE }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(wait_for(|| m.lock().unwrap().deleted).await);
    let _ = std::fs::remove_dir_all(&dir);
}
