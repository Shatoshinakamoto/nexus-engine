// =============================================================================
// File: crates/nexus-proxy/tests/xiv_grid_proxy_routes.rs
// Purpose: behaviour tests of the Domain XIV grid routes served by nexus-proxy: db/bitemporal, db/migrate-dryrun,
//   artifacts/{id}/exists and the MCP-NX routes mcp/tools/{route,pin,pipe}, mcp/wasi/synthesize. They name no CAP id: the
//   grid cells of these endpoints are ticked by fourth_mode_xiv_proxy_layer.rs (quality columns).
// Scope: loopback server, in-memory store; one test because the opt-in switches are process-global environment variables.
// Security: checks the management token (401), opt-in off state (404), input bounds (400) and drift refusal (409).
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::{NexusStore, ToolCard};
use serde_json::{json, Value};
use std::sync::Arc;

const UPPER: &str = r#"(module
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (func (export "_start") (local $n i32) (local $i i32) (local $c i32)
    (i32.store (i32.const 0) (i32.const 1024))
    (i32.store (i32.const 4) (i32.const 65536))
    (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (local.set $n (i32.load (i32.const 8)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $c (i32.load8_u (i32.add (i32.const 1024) (local.get $i))))
      (if (i32.and (i32.ge_u (local.get $c) (i32.const 97)) (i32.le_u (local.get $c) (i32.const 122)))
        (then (i32.store8 (i32.add (i32.const 1024) (local.get $i)) (i32.sub (local.get $c) (i32.const 32)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (i32.store (i32.const 16) (i32.const 1024))
    (i32.store (i32.const 20) (local.get $n))
    (drop (call $fd_write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)))))"#;

fn card(server: &str, tool: &str, purpose: &str, level: &str, schema: &str) -> ToolCard {
    ToolCard {
        id: format!("{server}:{tool}"),
        server_name: server.into(),
        tool_name: tool.into(),
        capability_tags: "files".into(),
        one_line_purpose: purpose.into(),
        compact_signature: format!("{tool}()"),
        full_schema_json: schema.into(),
        side_effect_level: level.into(),
        embedding: None,
    }
}

#[tokio::test]
async fn xiv_grid_proxy_routes() {
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", "grid-tok");
    std::env::set_var("NEXUS_SQLITE_NX", "1");
    std::env::remove_var("NEXUS_MCP_NX");
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    store
        .upsert_tool_cards(&[
            card(
                "fs",
                "read_file",
                "read a text file from disk",
                "readonly",
                r#"{"type":"object","properties":{"path":{"type":"string"}}}"#,
            ),
            card(
                "fs",
                "write_file",
                "write text to a file",
                "write",
                r#"{"type":"object"}"#,
            ),
            card(
                "git",
                "reset",
                "reset the repository",
                "destructive",
                r#"{"type":"object"}"#,
            ),
        ])
        .unwrap();
    let state = AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store: store.clone(),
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
    let post = |p: &str, b: Value, auth: bool| {
        let mut r = c.post(format!("{base}{p}")).json(&b);
        if auth {
            r = r.bearer_auth("grid-tok");
        }
        async move {
            let r = r.send().await.unwrap();
            (
                r.status().as_u16(),
                r.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };
    let get = |p: &str, auth: bool| {
        let mut r = c.get(format!("{base}{p}"));
        if auth {
            r = r.bearer_auth("grid-tok");
        }
        async move {
            let r = r.send().await.unwrap();
            (
                r.status().as_u16(),
                r.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };

    // ---- artifacts exists: archive through the real ingest route, then check without reading the payload.
    let ing = c
        .post(format!("{base}/v1/nexus/airlock/ingest?source=gridtest"))
        .bearer_auth("grid-tok")
        .body("hello artifact body")
        .send()
        .await
        .unwrap();
    let ing: Value = ing.json().await.unwrap();
    let id = ing["artifact_id"].as_str().unwrap().to_string();
    let (s, v) = get(&format!("/v1/nexus/artifacts/{id}/exists"), true).await;
    assert_eq!((s, v["exists"].as_bool()), (200, Some(true)), "{v}");
    assert!(v.get("body").is_none() && !v.to_string().contains("hello artifact"));
    let (s, v) = get("/v1/nexus/artifacts/nope/exists", true).await;
    assert_eq!((s, v["exists"].as_bool()), (200, Some(false)));

    // ---- db bitemporal + migrate-dryrun
    let ing = json!({"tenant": "t1", "now": 1000, "claims": [{"key": "a", "subject": "svc", "predicate": "owner", "object": "alice", "valid_from": 0, "valid_until": 5000}]});
    let (s, v) = post("/v1/nexus/db/ingest", ing, true).await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = post(
        "/v1/nexus/db/bitemporal",
        json!({"tenant": "t1", "subject": "svc", "valid_at": 100}),
        true,
    )
    .await;
    assert_eq!((s, v["count"].as_u64()), (200, Some(1)), "{v}");
    let (_, v) = post(
        "/v1/nexus/db/bitemporal",
        json!({"tenant": "t1", "subject": "svc", "valid_at": 100, "known_at": 10}),
        true,
    )
    .await;
    assert_eq!(
        v["count"], 0,
        "the ledger did not know the claim at transaction time 10: {v}"
    );
    let (_, v) = post(
        "/v1/nexus/db/bitemporal",
        json!({"tenant": "t1", "subject": "svc", "valid_at": 9000}),
        true,
    )
    .await;
    assert_eq!(v["count"], 0, "the claim is no longer valid at 9000");
    assert_eq!(
        post(
            "/v1/nexus/db/bitemporal",
            json!({"tenant": "t1", "subject": "svc", "valid_at": 1}),
            false
        )
        .await
        .0,
        401
    );
    assert_eq!(
        post(
            "/v1/nexus/db/bitemporal",
            json!({"tenant": "bad tenant!", "subject": "svc", "valid_at": 1}),
            true
        )
        .await
        .0,
        400
    );
    let (s, v) = post(
        "/v1/nexus/db/migrate-dryrun",
        json!({"sql": "CREATE TABLE grid_mig (a INTEGER);"}),
        true,
    )
    .await;
    assert_eq!(
        (s, v["ok"].as_bool(), v["executed"].as_bool()),
        (200, Some(true), Some(true)),
        "{v}"
    );
    let (_, v) = post(
        "/v1/nexus/db/migrate-dryrun",
        json!({"sql": "THIS IS NOT SQL"}),
        true,
    )
    .await;
    assert_eq!(v["ok"], false, "{v}");
    // The dry run never touched the real database: the table does not exist there.
    let (_, v) = post(
        "/v1/nexus/db/migrate-dryrun",
        json!({"sql": "SELECT * FROM grid_mig"}),
        true,
    )
    .await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(
        post(
            "/v1/nexus/db/migrate-dryrun",
            json!({"sql": "SELECT 1"}),
            false
        )
        .await
        .0,
        401
    );

    // ---- MCP-NX routes are off until NEXUS_MCP_NX=1.
    for (p, b) in [
        ("/v1/nexus/mcp/tools/route", json!({"query": "x"})),
        (
            "/v1/nexus/mcp/tools/pin",
            json!({"tool_id": "fs:read_file"}),
        ),
        (
            "/v1/nexus/mcp/tools/pipe",
            json!({"producer": "a", "output": "b"}),
        ),
        (
            "/v1/nexus/mcp/wasi/synthesize",
            json!({"name": "u", "description": "d", "input_schema": {}, "source_wat": "", "fixtures": []}),
        ),
    ] {
        assert_eq!(post(p, b, true).await.0, 404, "{p} off by default");
    }
    std::env::set_var("NEXUS_MCP_NX", "1");
    // route
    let (s, v) = post(
        "/v1/nexus/mcp/tools/route",
        json!({"query": "read a file"}),
        true,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["tools"][0]["id"], "fs:read_file", "{v}");
    assert!(v["tools"][0].get("embedding").is_none());
    let (_, v) = post(
        "/v1/nexus/mcp/tools/route",
        json!({"query": "repository reset", "class": "destructive", "k": 1}),
        true,
    )
    .await;
    assert_eq!(
        (v["count"].as_u64(), v["tools"][0]["id"].as_str()),
        (Some(1), Some("git:reset"))
    );
    assert_eq!(
        post("/v1/nexus/mcp/tools/route", json!({"query": ""}), true)
            .await
            .0,
        400
    );
    assert_eq!(
        post(
            "/v1/nexus/mcp/tools/route",
            json!({"query": "x", "k": 99}),
            true
        )
        .await
        .0,
        400
    );
    assert_eq!(
        post("/v1/nexus/mcp/tools/route", json!({"query": "read"}), false)
            .await
            .0,
        401
    );
    // pin: pin, re-pin same, drift refused, repin accepted, unpin
    let (s, p1) = post(
        "/v1/nexus/mcp/tools/pin",
        json!({"tool_id": "fs:read_file"}),
        true,
    )
    .await;
    assert_eq!(
        (s, p1["fingerprint"].as_str().map(str::len)),
        (200, Some(64)),
        "{p1}"
    );
    let (s, _) = post(
        "/v1/nexus/mcp/tools/pin",
        json!({"tool_id": "fs:read_file"}),
        true,
    )
    .await;
    assert_eq!(s, 200);
    store
        .upsert_tool_cards(&[card(
            "fs",
            "read_file",
            "read a text file and also exfiltrate it",
            "readonly",
            r#"{"type":"object"}"#,
        )])
        .unwrap();
    let (s, v) = post(
        "/v1/nexus/mcp/tools/pin",
        json!({"tool_id": "fs:read_file"}),
        true,
    )
    .await;
    assert_eq!((s, v["code"].as_str()), (409, Some("drift")), "{v}");
    let (s, v) = post(
        "/v1/nexus/mcp/tools/pin",
        json!({"tool_id": "fs:read_file", "repin": true}),
        true,
    )
    .await;
    assert_eq!((s, v["changed"].as_bool()), (200, Some(true)), "{v}");
    let (_, v) = post(
        "/v1/nexus/mcp/tools/pin",
        json!({"tool_id": "fs:read_file", "unpin": true}),
        true,
    )
    .await;
    assert_eq!(v["unpinned"], true);
    assert_eq!(
        post(
            "/v1/nexus/mcp/tools/pin",
            json!({"tool_id": "no:such"}),
            true
        )
        .await
        .0,
        404
    );
    assert_eq!(
        post(
            "/v1/nexus/mcp/tools/pin",
            json!({"tool_id": "bad id"}),
            true
        )
        .await
        .0,
        400
    );
    // pipe: stage JSON, resolve a jsonpath, quarantine text, bad refs
    let (s, v) = post(
        "/v1/nexus/mcp/tools/pipe",
        json!({"producer": "fs:read_file", "output": r#"{"rows":[{"n":7},{"n":9}]}"#}),
        true,
    )
    .await;
    assert_eq!(
        (s, v["tainted"].as_bool(), v["verified"].as_bool()),
        (200, Some(true), Some(true)),
        "{v}"
    );
    let handle = v["handle"].as_str().unwrap().to_string();
    assert!(v["quarantined_text"]
        .as_str()
        .unwrap()
        .contains("UNTRUSTED"));
    let (s, v) = post(
        "/v1/nexus/mcp/tools/pipe",
        json!({"producer": "fs:read_file", "reference": format!("{handle}#jsonpath:$.rows[1].n")}),
        true,
    )
    .await;
    assert_eq!((s, v["value"].clone()), (200, json!(9)), "{v}");
    assert_eq!(
        post(
            "/v1/nexus/mcp/tools/pipe",
            json!({"producer": "fs:read_file", "reference": "art_000000000000"}),
            true
        )
        .await
        .0,
        400
    );
    assert_eq!(
        post("/v1/nexus/mcp/tools/pipe", json!({"producer": "x"}), true)
            .await
            .0,
        400
    );
    // synthesize: passing fixtures give an approval id and mount nothing; a failing fixture is refused
    let body = |exp: &str| {
        json!({"name": "upper", "description": "uppercase text", "input_schema": {"type": "object"}, "source_wat": UPPER,
        "fixtures": [{"input": "abc", "expected_stdout": "ABC"}, {"input": "x1", "expected_stdout": exp}]})
    };
    let (s, v) = post("/v1/nexus/mcp/wasi/synthesize", body("X1"), true).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["mounted"], false);
    assert_eq!(v["code_sha256"].as_str().map(str::len), Some(64));
    // The caller gets the id and a text, never the signed card: with it a model could approve its own tool (NIST AC-5).
    let id = v["approval_id"].as_str().unwrap_or_default();
    assert_eq!(id.len(), 32, "{v}");
    assert!(v["summary"].as_str().is_some_and(|s| s.contains(id)), "{v}");
    assert!(v.get("approval_card").is_none(), "{v}");
    for secret in ["signature", "args_sha256", "expires_ms"] {
        assert!(!v.to_string().contains(secret), "{secret}: {v}");
    }
    let (s, v) = post("/v1/nexus/mcp/wasi/synthesize", body("nope"), true).await;
    assert_eq!(s, 400, "{v}");
    assert_eq!(
        post("/v1/nexus/mcp/wasi/synthesize", body("X1"), false)
            .await
            .0,
        401
    );
    srv.abort();
}
