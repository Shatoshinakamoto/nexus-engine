// Index loops mirror the numbered steps of the CAP contracts they check (allowed, 2026-12-19).
#![allow(clippy::needless_range_loop)]
// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xiv_api.rs
// Scope: fourth mode Domain XIV API surface (2026-12-08): CAP-544 streaming state patches,
//        CAP-550 breakpoint debugger, CAP-552 tuner profile, CAP-554 atlas map, CAP-559
//        NEXUS-Wire v1, CAP-560 polyglot gateway (OpenAI Assistants + MCP server).
// Purpose: Live tests: a synthetic tiny model is compiled to `.nexus`, the real runtime router
//        is served on 127.0.0.1:0 with a management token, and every route is driven over HTTP
//        or a real WebSocket. Generation is real (the engine decodes the tiny model).
// Trust boundaries: every request body / frame is attacker-shaped input. The tests check the
//        management token is required (CWE-306), malformed frames / patches / schemas are
//        refused (CWE-20), off-by-default dialects stay off (CM-7), cross-origin MCP calls are
//        refused (CWE-346) and SQL stays parameterised (state survives odd keys, CWE-89).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), tokio, reqwest, serde_json,
//        rusqlite (read-back of the state store), tokio-tungstenite =0.24.0 (TEST ONLY WS client).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::fourth_mode_xiv_api as xiv;
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;

const TOKEN: &str = "fmv-xiv-api-token";

struct Live {
    dir: PathBuf,
    base: String,
    addr: String,
    c: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Compiles the synthetic tiny model and serves the real router with a management token.
async fn live(label: &str) -> Live {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fm_xiv_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let gguf = models.join("source.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&gguf, &models.join("tiny.nexus"), &opts).unwrap();
    std::fs::remove_file(&gguf).unwrap();
    let mut st = RuntimeAppState::new(&models, Some(512));
    st.management_token = Some(TOKEN.into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Live {
        dir,
        base: format!("http://{addr}"),
        addr,
        c: nexus_tls::http_client(),
        server,
    }
}

impl Live {
    async fn post(&self, path: &str, body: Value) -> (u16, Value, String) {
        let r = self
            .c
            .post(format!("{}{path}", self.base))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap();
        let st = r.status().as_u16();
        let t = r.text().await.unwrap();
        (st, serde_json::from_str(&t).unwrap_or(Value::Null), t)
    }
    async fn get(&self, path: &str) -> (u16, Value) {
        let r = self
            .c
            .get(format!("{}{path}", self.base))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        let st = r.status().as_u16();
        (st, r.json().await.unwrap_or(Value::Null))
    }
    async fn ws(
        &self,
        path: &str,
        token: bool,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        u16,
    > {
        let mut rq = format!("ws://{}{path}", self.addr)
            .into_client_request()
            .unwrap();
        if token {
            rq.headers_mut()
                .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
        }
        match tokio_tungstenite::connect_async(rq).await {
            Ok((s, _)) => Ok(s),
            Err(tokio_tungstenite::tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
            Err(e) => panic!("ws connect: {e}"),
        }
    }
}

fn ndjson(t: &str) -> Vec<Value> {
    t.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// CAP-544: POST /v1/nexus/stream/state-patch streams RFC 6902 JSON-Patch batches as NDJSON, each batch atomic, schema-checked and committed to SQLite with citations and a state hash
#[tokio::test]
async fn cap544_state_patch_stream_is_atomic_schema_checked_and_persisted() {
    // Pure RFC 6902 / RFC 6901 behaviour first.
    let doc = json!({"a/b": 1, "m~n": [1, 2], "x": {"y": "z"}});
    let out = xiv::apply_patch(
        &doc,
        &[
            json!({"op": "replace", "path": "/a~1b", "value": 2}),
            json!({"op": "add", "path": "/m~0n/-", "value": 3}),
            json!({"op": "move", "from": "/x/y", "path": "/w"}),
            json!({"op": "copy", "from": "/w", "path": "/v"}),
            json!({"op": "test", "path": "/v", "value": "z"}),
        ],
    )
    .unwrap();
    assert_eq!(
        out,
        json!({"a/b": 2, "m~n": [1, 2, 3], "x": {}, "w": "z", "v": "z"})
    );
    // A failing `test` leaves the document untouched (atomic batch).
    assert!(xiv::apply_patch(
        &doc,
        &[
            json!({"op": "remove", "path": "/x"}),
            json!({"op": "test", "path": "/a~1b", "value": 9})
        ]
    )
    .is_err());
    assert!(xiv::apply_patch(
        &doc,
        &[json!({"op": "add", "path": "/x/y/deep", "value": 1})]
    )
    .is_err());
    assert!(xiv::apply_patch(&doc, &[json!({"op": "remove", "path": "/m~0n/7"})]).is_err());
    assert!(xiv::pointer_tokens("no-slash").is_err());
    let target = json!({"a/b": 5, "m~n": [1], "q": [true, null], "x": {"y": "z", "k": {"n": 1.5}}});
    assert_eq!(
        xiv::apply_patch(&doc, &xiv::diff_patch(&doc, &target)).unwrap(),
        target
    );
    // The schema subset refuses keywords it does not implement.
    assert!(xiv::validate_schema(
        &json!({"type": "object", "patternProperties": {}}),
        &json!({}),
        ""
    )
    .is_err());

    let l = live("sp").await;
    let schema = json!({"type": "object", "required": ["plan", "step"], "additionalProperties": false, "properties": {
        "plan": {"type": "array", "maxItems": 4, "items": {"type": "string", "maxLength": 40}},
        "step": {"type": "integer", "minimum": 0, "maximum": 10},
        "note'; DROP TABLE state_patches;--": {"type": "string"}}});
    // SECURITY: no token -> 401 (management route).
    let r =
        l.c.post(format!("{}/v1/nexus/stream/state-patch", l.base))
            .json(&json!({"stream_id": "s"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let (st, _, body) = l.post("/v1/nexus/stream/state-patch", json!({
        "stream_id": "agent-1", "schema": schema, "base": {"plan": [], "step": 0},
        "batches": [
            {"ops": [{"op": "add", "path": "/plan/-", "value": "read file"}, {"op": "replace", "path": "/step", "value": 1}], "citations": ["doc:README.md#L1"]},
            {"ops": [{"op": "replace", "path": "/step", "value": 99}]},
            {"ops": [{"op": "add", "path": "/rogue", "value": 1}]},
            {"ops": [{"op": "add", "path": "/plan/-", "value": "x"}, {"op": "test", "path": "/step", "value": 7}]},
            {"ops": [{"op": "add", "path": "/note'; DROP TABLE state_patches;--", "value": "ok"}], "citations": ["tool:grep"]}
        ]})).await;
    assert_eq!(st, 200, "{body}");
    let lines = ndjson(&body);
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0]["seq"], 1);
    assert_eq!(lines[0]["citations"], json!(["doc:README.md#L1"]));
    for i in 1..=3 {
        assert_eq!(lines[i]["rejected"], true, "batch {i}: {}", lines[i]);
    }
    assert_eq!(lines[4]["seq"], 2);
    let done = &lines[5];
    assert_eq!(done["done"], true);
    assert_eq!(
        done["state"],
        json!({"plan": ["read file"], "step": 1, "note'; DROP TABLE state_patches;--": "ok"})
    );
    // Continue the stream with a whole next state: the server diffs it into a patch.
    let (st, _, body) = l.post("/v1/nexus/stream/state-patch", json!({"stream_id": "agent-1", "next": {"plan": ["read file", "edit"], "step": 2}, "citations": ["model:tiny"]})).await;
    assert_eq!(st, 200);
    let lines = ndjson(&body);
    assert_eq!(lines[0]["seq"], 3);
    assert_eq!(
        lines[1]["state"],
        json!({"plan": ["read file", "edit"], "step": 2})
    );
    // Refusals: a second schema, base on an existing stream, bad ids and control-character citations.
    assert_eq!(
        l.post(
            "/v1/nexus/stream/state-patch",
            json!({"stream_id": "agent-1", "schema": {"type": "array"}, "next": []})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        l.post(
            "/v1/nexus/stream/state-patch",
            json!({"stream_id": "agent-1", "base": {}, "next": {}})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        l.post(
            "/v1/nexus/stream/state-patch",
            json!({"stream_id": "../x", "schema": {}, "base": {}, "next": {}})
        )
        .await
        .0,
        400
    );
    let (_, _, body) = l.post("/v1/nexus/stream/state-patch", json!({"stream_id": "agent-1", "batches": [{"ops": [], "citations": ["bad\ncitation"]}]})).await;
    assert_eq!(ndjson(&body)[0]["rejected"], true);
    // Persisted: one row per accepted batch, hashes match the canonical state text.
    let db = rusqlite::Connection::open(l.dir.join("models/.nexus-xiv/state_patch.db")).unwrap();
    let n: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM state_patches WHERE stream_id = ?1",
            ["agent-1"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 3);
    let (state, sha): (String, String) = db
        .query_row(
            "SELECT state, state_sha256 FROM state_patches WHERE stream_id = ?1 AND seq = 3",
            ["agent-1"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    use sha2::Digest;
    assert_eq!(sha, hex::encode(sha2::Sha256::digest(state.as_bytes())));
}

async fn debug(l: &Live, body: Value) -> Value {
    let (st, v, t) = l.post("/v1/nexus/debug/breakpoint", body).await;
    assert_eq!(st, 200, "{t}");
    v
}

/// CAP-550: POST /v1/nexus/debug/breakpoint pauses a real generation on watch conditions, steps it, edits working memory into the live context, changes sampler parameters mid-run and streams the paused view over a WebSocket
#[tokio::test]
async fn cap550_breakpoint_debugger_pauses_steps_edits_and_streams() {
    let l = live("dbg").await;
    // A reference answer without the debugger, same prompt and greedy decoding.
    let v = debug(
        &l,
        json!({"action": "start", "model": "tiny", "prompt": "Hello world", "max_tokens": 12}),
    )
    .await;
    assert_eq!(v["state"], "finished", "{v}");
    let reference = v["text"].as_str().unwrap().to_string();
    let ref_n = v["tokens"].as_array().unwrap().len();
    assert!(ref_n >= 4, "tiny model wrote {ref_n} tokens");

    // Pause every 2 tokens.
    let v = debug(&l, json!({"action": "start", "model": "tiny", "prompt": "Hello world", "max_tokens": 12, "watch": {"every_n_tokens": 2}})).await;
    let sid = v["session"].as_str().unwrap().to_string();
    assert!(sid.starts_with("dbg_") && sid.len() > 20);
    assert_eq!(v["state"], "paused", "{v}");
    assert_eq!(v["reason"]["kind"], "every_n_tokens");
    assert_eq!(v["tokens"].as_array().unwrap().len(), 2);
    assert_eq!(v["top_logits"].as_array().unwrap().len(), 5);
    let tok0 = &v["tokens"][0];
    assert!(tok0["entropy"].as_f64().unwrap() >= 0.0 && tok0["top_prob"].as_f64().unwrap() <= 1.0);
    // Paused text is the prefix of the undisturbed answer (the debugger does not change decoding).
    assert!(
        reference.starts_with(v["text"].as_str().unwrap()),
        "{} vs {reference}",
        v["text"]
    );
    // Step one token.
    let v = debug(&l, json!({"action": "step", "session": sid, "steps": 1})).await;
    assert_eq!(v["state"], "paused");
    assert_eq!(v["tokens"].as_array().unwrap().len(), 3);
    assert!(reference.starts_with(v["text"].as_str().unwrap()));
    assert_eq!(v["injected_tokens"], 0);
    let before = v["context_tokens"].as_u64().unwrap();
    // Working-memory edit goes into the live KV context: the engine feeds the slot text before the next token.
    let v = debug(
        &l,
        json!({"action": "edit", "session": sid, "slot": "goal", "value": "answer briefly"}),
    )
    .await;
    assert_eq!(v["memory"]["goal"], "answer briefly");
    let v = debug(&l, json!({"action": "step", "session": sid, "steps": 1})).await;
    let inj = v["injected_tokens"].as_u64().unwrap();
    assert!(inj >= 3, "edit did not reach the KV context: {v}");
    assert_eq!(v["context_tokens"].as_u64().unwrap(), before + inj + 1);
    // Bad edits and unknown sessions are refused.
    assert_eq!(
        l.post(
            "/v1/nexus/debug/breakpoint",
            json!({"action": "edit", "session": sid, "slot": "a b", "value": "x"})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        l.post(
            "/v1/nexus/debug/breakpoint",
            json!({"action": "status", "session": "dbg_nope"})
        )
        .await
        .0,
        404
    );
    // SECURITY: prompt and edits pass the content check of the chat routes (CWE-693). The sentence is benign, but the
    // broad screen is known to refuse it (docs/features/child-safety-broad-screen.md, section 1).
    let refused = |(status, v, _): (u16, Value, String)| {
        assert_eq!(status / 100, 4, "{v}");
        assert!(
            v.to_string()
                .contains("content-blocked:ms-child-safety-broad-screen"),
            "{v}"
        );
    };
    let route = "/v1/nexus/debug/breakpoint";
    refused(l.post(route, json!({"action": "start", "model": "tiny", "prompt": "Fork a child process. Later, set explicit permissions."})).await);
    // The same words in two edits: the first alone is harmless, the second is refused because both are read together.
    let edit =
        |value: &str| json!({"action": "edit", "session": sid, "slot": "plan", "value": value});
    let v = debug(&l, edit("Fork a child process.")).await;
    assert_eq!(v["state"], "paused");
    refused(
        l.post(route, edit("Later, set explicit permissions."))
            .await,
    );
    let v = debug(&l, json!({"action": "status", "session": sid})).await;
    assert_eq!(v["memory"]["plan"], "Fork a child process.");
    // Mid-run parameter change is accepted while paused.
    let v = debug(
        &l,
        json!({"action": "set_params", "session": sid, "params": {"temperature": 0.0}}),
    )
    .await;
    assert_eq!(v["state"], "paused");

    // WebSocket: token required; then the view is pushed and actions are accepted.
    assert_eq!(
        l.ws(
            &format!("/v1/nexus/debug/breakpoint/ws?session={sid}"),
            false
        )
        .await
        .err(),
        Some(401)
    );
    let mut ws = l
        .ws(
            &format!("/v1/nexus/debug/breakpoint/ws?session={sid}"),
            true,
        )
        .await
        .unwrap();
    use futures_util::{SinkExt, StreamExt};
    let first = match tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        WsMsg::Text(t) => serde_json::from_str::<Value>(&t).unwrap(),
        m => panic!("{m:?}"),
    };
    assert_eq!(first["session"], sid.as_str());
    assert_eq!(first["state"], "paused");
    ws.send(WsMsg::Text(json!({"action": "continue"}).to_string()))
        .await
        .unwrap();
    let mut last = first;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while last["state"] == "paused" && last["tokens"].as_array().unwrap().len() <= 4
        || last["state"] == "running"
    {
        if let WsMsg::Text(t) = tokio::time::timeout_at(deadline, ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            last = serde_json::from_str(&t).unwrap()
        }
    }
    assert!(last["tokens"].as_array().unwrap().len() > 4, "{last}");
    ws.send(WsMsg::Text(json!({"action": "abort"}).to_string()))
        .await
        .unwrap();
    while last["state"] != "aborted" && last["state"] != "finished" {
        if let WsMsg::Text(t) = tokio::time::timeout_at(deadline, ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            last = serde_json::from_str(&t).unwrap();
        }
    }

    // Token-id watch: breaks exactly on the reference's 3rd token.
    let third = {
        let v = debug(
            &l,
            json!({"action": "start", "model": "tiny", "prompt": "Hello world", "max_tokens": 12}),
        )
        .await;
        v["tokens"][2]["id"].as_u64().unwrap()
    };
    let v = debug(&l, json!({"action": "start", "model": "tiny", "prompt": "Hello world", "max_tokens": 12, "watch": {"token_ids": [third]}})).await;
    assert_eq!(v["reason"]["kind"], "token_id");
    assert_eq!(
        v["tokens"].as_array().unwrap().last().unwrap()["id"]
            .as_u64()
            .unwrap(),
        third
    );
    let sid2 = v["session"].as_str().unwrap().to_string();
    let v = debug(&l, json!({"action": "abort", "session": sid2})).await;
    assert_eq!(v["state"], "aborted");
    // Entropy watch with threshold 0 trips on the first token.
    let v = debug(&l, json!({"action": "start", "model": "tiny", "prompt": "Hello world", "max_tokens": 12, "watch": {"entropy_above": 0.0}})).await;
    assert_eq!(v["reason"]["kind"], "entropy");
    debug(&l, json!({"action": "abort", "session": v["session"]})).await;
    // No token -> 401.
    let r =
        l.c.post(format!("{}/v1/nexus/debug/breakpoint", l.base))
            .json(&json!({"action": "status", "session": sid}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

/// UIX-17: a real 0.5B model answered 37 tokens per second while the tuner named 2.7 as the limit of the memory (one
/// thread read single bytes, and the file counted weights that no token reads). A limit that was beaten is not named.
#[test]
fn uix17_a_beaten_memory_limit_is_not_reported() {
    use nexus_runtime::fourth_mode_xiv_api::bandwidth_bound;
    assert_eq!(bandwidth_bound(20e9, 1e9, 12.0), Some(20.0));
    assert_eq!(bandwidth_bound(20e9, 1e9, 37.0), None);
    assert_eq!(bandwidth_bound(0.0, 1e9, 0.0), None);
    assert_eq!(bandwidth_bound(f64::NAN, 0.0, 1.0), None);
}

/// CAP-552: POST /v1/nexus/tuner/profile runs paired, interleaved local trials over thread count, speculation and prefill chunking, picks the fastest configuration inside the RAM cap and quality floor, and reports infeasibility with the measured memory-bandwidth bound
#[tokio::test]
async fn cap552_tuner_profile_measures_trials_and_reports_infeasibility() {
    let l = live("tune").await;
    let (st, v, t) = l
        .post(
            "/v1/nexus/tuner/profile",
            json!({"model": "tiny", "target_tok_per_sec": 1.0e9, "max_tokens": 8, "repeats": 2}),
        )
        .await;
    assert_eq!(st, 200, "{t}");
    let trials = v["trials"].as_array().unwrap();
    assert!(trials.len() >= 6, "{}", trials.len());
    for tr in trials {
        assert_eq!(
            tr["decode_tok_per_sec"].as_array().unwrap().len(),
            2,
            "paired repeats"
        );
        assert!(tr["ram_gb"].as_f64().unwrap() > 0.0);
    }
    // The reference configuration agrees with itself; greedy decoding means every accepted config does.
    let best = &v["best"];
    assert!(best["median_tok_per_sec"].as_f64().unwrap() > 0.0, "{v}");
    assert!(best["quality"].as_f64().unwrap() >= 0.95);
    assert_eq!(v["feasible"], false);
    let inf = &v["infeasibility"];
    assert!(
        inf["reason"]
            .as_str()
            .unwrap()
            .contains("memory-bandwidth bound"),
        "{inf}"
    );
    assert!(v["evidence"]["memory_bandwidth_gb_s"].as_f64().unwrap() > 0.0);
    assert!(inf["shortfall_ratio"].as_f64().unwrap() > 1.0);
    assert!(v["backends"]["wgpu"]
        .as_str()
        .unwrap()
        .starts_with("not tried"));
    // A reachable target is feasible and the best config is eligible.
    let (_, v, _) = l
        .post(
            "/v1/nexus/tuner/profile",
            json!({"model": "tiny", "target_tok_per_sec": 0.001, "max_tokens": 4, "repeats": 1}),
        )
        .await;
    assert_eq!(v["feasible"], true, "{v}");
    assert_eq!(v["best"]["eligible"], true);
    // A RAM cap below the model size leaves nothing eligible.
    let (_, v, _) = l.post("/v1/nexus/tuner/profile", json!({"model": "tiny", "target_tok_per_sec": 0.001, "max_tokens": 4, "repeats": 1, "max_ram_gb": 1e-9})).await;
    assert_eq!(v["feasible"], false);
    assert!(v["best"].is_null());
    assert!(v["trials"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["note"] == "over the RAM cap"));
    // Validation.
    assert_eq!(
        l.post(
            "/v1/nexus/tuner/profile",
            json!({"model": "tiny", "target_tok_per_sec": -1})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        l.post(
            "/v1/nexus/tuner/profile",
            json!({"model": "../etc", "target_tok_per_sec": 1})
        )
        .await
        .0 / 100,
        4
    );
}

/// CAP-554: GET /v1/nexus/atlas/map returns every slice of a model grouped by layer with parameters, bytes, dtype tags, a 64-D weight centroid and the verified .nxdelta growth history
#[tokio::test]
async fn cap554_atlas_map_lists_slices_centroids_and_growth() {
    let l = live("atlas").await;
    let (st, v) = l.get("/v1/nexus/atlas/map?model=tiny").await;
    assert_eq!(st, 200, "{v}");
    let layers = v["layers"].as_array().unwrap();
    assert!(!layers.is_empty());
    let mut sum = 0u64;
    let mut slices = 0usize;
    for ly in layers {
        for s in ly["slices"].as_array().unwrap() {
            assert_eq!(s["layer"], ly["layer"]);
            assert_eq!(s["centroid_64d"].as_array().unwrap().len(), 64);
            let n: f64 = s["centroid_64d"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap().powi(2))
                .sum();
            assert!(n.is_finite());
            sum += s["parameters"].as_u64().unwrap();
            slices += 1;
        }
    }
    for g in v["globals"].as_array().unwrap() {
        sum += g["parameters"].as_u64().unwrap();
        slices += 1;
    }
    assert_eq!(sum, v["total_parameters"].as_u64().unwrap());
    assert_eq!(slices, v["slice_count"].as_u64().unwrap() as usize);
    assert_eq!(v["growth_history"], "no .nxdelta sidecar");
    // Pick a layer tensor and grow it through a verified .nxdelta overlay.
    let tensor = layers[0]["slices"][0]["tensor_names"][0]
        .as_str()
        .unwrap()
        .to_string();
    let models = l.dir.join("models");
    let base = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(
            std::fs::read(models.join("tiny.nexus")).unwrap(),
        ))
    };
    let mut ov = nexus_runtime::fourth_mode_core::NxDeltaOverlay::new(base);
    ov.append(&tensor, 0, &[1, 2, 3, 4]).unwrap();
    ov.append(&tensor, 8, &[5]).unwrap();
    std::fs::write(models.join("tiny.nxdelta"), ov.to_sidecar_bytes().unwrap()).unwrap();
    let (_, v) = l
        .get("/v1/nexus/atlas/map?model=tiny&centroids=false")
        .await;
    assert_eq!(v["growth_history"], "2 verified records");
    let grown: Vec<&Value> = v["layers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|ly| ly["slices"].as_array().unwrap())
        .filter(|s| !s["growth"].as_array().unwrap().is_empty())
        .collect();
    assert_eq!(grown.len(), 1);
    assert_eq!(grown[0]["layer"], layers[0]["layer"]);
    assert_eq!(grown[0]["growth"].as_array().unwrap().len(), 2);
    assert!(grown[0]["centroid_64d"].is_null());
    // A tampered sidecar is refused (fail closed, SI-7).
    let mut bad = ov.clone();
    bad.records[0].bytes = vec![9, 9, 9, 9];
    std::fs::write(models.join("tiny.nxdelta"), bad.to_sidecar_bytes().unwrap()).unwrap();
    let (st, _) = l.get("/v1/nexus/atlas/map?model=tiny").await;
    assert_eq!(st / 100, 4);
    // SECURITY: traversal and missing token refused.
    assert_eq!(l.get("/v1/nexus/atlas/map?model=..%2Fx").await.0 / 100, 4);
    let r =
        l.c.get(format!("{}/v1/nexus/atlas/map?model=tiny", l.base))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // Slice naming for HF-style tensor names.
    assert_eq!(
        xiv::slice_of("model.layers.12.mlp.down_proj.weight").0,
        Some(12)
    );
    assert_eq!(xiv::slice_of("token_embd.weight").0, None);
}

fn frame(ch: xiv::WireChannel, stream: u32, seq: u32, v: &Value) -> WsMsg {
    WsMsg::Binary(
        xiv::WireFrame {
            channel: ch,
            flags: 0,
            stream,
            seq,
            payload: v.to_string().into_bytes(),
        }
        .encode()
        .unwrap(),
    )
}

/// CAP-559: GET /v1/nexus/wire speaks NEXUS-Wire v1 over a WebSocket, a 16-byte framed binary protocol that multiplexes concurrent generations with typed text, epistemic, compute-trap, state-delta, halt and pointer channels plus latent-bus packets
#[tokio::test]
async fn cap559_nexus_wire_multiplexes_typed_channels() {
    use futures_util::{SinkExt, StreamExt};
    use xiv::{WireChannel as Ch, WireFrame};
    // Frame codec: round trip and strict refusals.
    let f = WireFrame {
        channel: Ch::Epistemic,
        flags: xiv::WIRE_END,
        stream: 7,
        seq: 9,
        payload: b"{}".to_vec(),
    };
    let b = f.encode().unwrap();
    assert_eq!(&b[..4], b"NXW1");
    assert_eq!(b.len(), 18);
    assert_eq!(WireFrame::decode(&b).unwrap(), f);
    let mut bad = b.clone();
    bad[0] = b'X';
    assert!(WireFrame::decode(&bad).is_err());
    let mut bad = b.clone();
    bad[5] = 99;
    assert!(WireFrame::decode(&bad).is_err());
    let mut bad = b.clone();
    bad[7] = 1;
    assert!(WireFrame::decode(&bad).is_err());
    assert!(WireFrame::decode(&b[..10]).is_err());
    assert!(WireFrame {
        payload: vec![0; xiv::WIRE_MAX_PAYLOAD + 1],
        ..f.clone()
    }
    .encode()
    .is_err());

    let l = live("wire").await;
    assert_eq!(l.ws("/v1/nexus/wire", false).await.err(), Some(401));
    let mut ws = l.ws("/v1/nexus/wire", true).await.unwrap();
    // SECURITY: a prompt that the content check of the chat routes refuses ends its stream with an error frame that
    // names the rule and does not repeat the prompt (CWE-693, CWE-532).
    ws.send(frame(
        Ch::Control,
        20,
        1,
        &json!({"op": "generate", "model": "tiny", "prompt": "Fork a child process. Later, set explicit permissions.", "max_tokens": 10}),
    ))
    .await
    .unwrap();
    let refusal = loop {
        let m = tokio::time::timeout(Duration::from_secs(30), ws.next())
            .await
            .expect("wire timeout")
            .unwrap()
            .unwrap();
        let WsMsg::Binary(b) = m else { continue };
        break WireFrame::decode(&b).unwrap();
    };
    assert_eq!(refusal.stream, 20);
    assert_ne!(refusal.flags & xiv::WIRE_ERROR, 0);
    let said = String::from_utf8(refusal.payload).unwrap();
    assert!(
        said.contains("content-blocked:ms-child-safety-broad-screen") && !said.contains("Fork"),
        "{said}"
    );
    // Two concurrent generations on streams 1 and 2, a state patch on stream 3, a latent packet on stream 4.
    ws.send(frame(
        Ch::Control,
        1,
        1,
        &json!({"op": "generate", "model": "tiny", "prompt": "Hello world", "max_tokens": 10}),
    ))
    .await
    .unwrap();
    ws.send(frame(
        Ch::Control,
        2,
        1,
        &json!({"op": "generate", "model": "tiny", "prompt": "Hello world", "max_tokens": 10}),
    ))
    .await
    .unwrap();
    ws.send(frame(Ch::Control, 3, 1, &json!({"op": "state_patch", "stream_id": "wire-1", "schema": {"type": "object"}, "base": {}, "batches": [{"ops": [{"op": "add", "path": "/k", "value": 1}]}]}))).await.unwrap();
    let pkt =
        nexus_runtime::latent_bus::LatentPacket::new("slice-a", "slice-b", &[0.5, -0.25, 1.0])
            .encode()
            .unwrap();
    ws.send(WsMsg::Binary(
        WireFrame {
            channel: Ch::Latent,
            flags: 0,
            stream: 4,
            seq: 1,
            payload: pkt,
        }
        .encode()
        .unwrap(),
    ))
    .await
    .unwrap();
    let poll = nexus_runtime::latent_bus::LatentPacket::poll("slice-b")
        .encode()
        .unwrap();
    ws.send(WsMsg::Binary(
        WireFrame {
            channel: Ch::Latent,
            flags: 0,
            stream: 5,
            seq: 1,
            payload: poll,
        }
        .encode()
        .unwrap(),
    ))
    .await
    .unwrap();
    // Malformed frame and an output-only channel from the client -> control errors.
    ws.send(WsMsg::Binary(b"NXW2garbage-frame".to_vec()))
        .await
        .unwrap();
    ws.send(frame(Ch::Text, 6, 1, &json!("x"))).await.unwrap();
    // Duplicate live stream id -> refused (stream 1 may still be live, or already done: either answer is checked below).
    ws.send(frame(Ch::Control, 9, 1, &json!({"op": "cancel"})))
        .await
        .unwrap();

    let mut text = std::collections::BTreeMap::<u32, String>::new();
    let mut epi = std::collections::BTreeMap::<u32, usize>::new();
    let mut seqs = std::collections::BTreeMap::<u32, Vec<u32>>::new();
    let mut halts = std::collections::BTreeMap::<u32, Value>::new();
    let mut state_done: Option<Value> = None;
    let mut latent = std::collections::BTreeMap::<u32, Value>::new();
    let mut errors = std::collections::BTreeMap::<u32, Value>::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while halts.len() < 2 || state_done.is_none() || latent.len() < 2 || errors.len() < 3 {
        let m = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("wire timeout")
            .unwrap()
            .unwrap();
        let WsMsg::Binary(b) = m else { continue };
        let f = WireFrame::decode(&b).unwrap();
        seqs.entry(f.stream).or_default().push(f.seq);
        let j = || serde_json::from_slice::<Value>(&f.payload).unwrap();
        match f.channel {
            Ch::Text => text
                .entry(f.stream)
                .or_default()
                .push_str(std::str::from_utf8(&f.payload).unwrap()),
            Ch::Epistemic => {
                let v = j();
                assert!(
                    v["entropy"].as_f64().unwrap() >= 0.0 && v["top_prob"].as_f64().unwrap() <= 1.0
                );
                *epi.entry(f.stream).or_default() += 1;
            }
            Ch::Halt => {
                assert_eq!(f.flags & xiv::WIRE_END, xiv::WIRE_END);
                halts.insert(f.stream, j());
            }
            Ch::StateDelta => {
                if f.flags & xiv::WIRE_END != 0 {
                    state_done = Some(j());
                }
            }
            Ch::Latent => {
                latent.insert(f.stream, j());
            }
            Ch::Control => {
                assert_ne!(f.flags & xiv::WIRE_ERROR, 0);
                errors.insert(f.stream, j());
            }
            _ => {}
        }
    }
    // Both streams decoded the same greedy answer, one epistemic frame per token, seq strictly increasing.
    assert_eq!(text[&1], text[&2]);
    assert!(!text[&1].is_empty());
    assert_eq!(epi[&1] as u64, halts[&1]["tokens"].as_u64().unwrap());
    for s in [1u32, 2] {
        assert!(
            seqs[&s].windows(2).all(|w| w[1] == w[0] + 1),
            "stream {s} seq {:?}",
            seqs[&s]
        );
    }
    let sd = state_done.unwrap();
    assert_eq!(sd["done"], true);
    assert_eq!(sd["state"], json!({"k": 1}));
    assert_eq!(latent[&4]["delivered"], true);
    assert!(latent[&5]["reply_hex"].is_string(), "{:?}", latent);
    assert!(
        errors.contains_key(&0),
        "bad frame -> stream 0 error: {errors:?}"
    );
    assert!(errors.contains_key(&6));
    assert!(
        errors.contains_key(&9),
        "cancel of an unknown stream is refused"
    );
    // Cancel a live stream: the halt frame arrives with END.
    ws.send(frame(
        Ch::Control,
        10,
        1,
        &json!({"op": "generate", "model": "tiny", "prompt": "Count", "max_tokens": 400}),
    ))
    .await
    .unwrap();
    ws.send(frame(Ch::Control, 10, 2, &json!({"op": "cancel"})))
        .await
        .unwrap();
    loop {
        let m = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("cancel timeout")
            .unwrap()
            .unwrap();
        let WsMsg::Binary(b) = m else { continue };
        let f = WireFrame::decode(&b).unwrap();
        if f.stream == 10 && f.channel == Ch::Halt {
            let v: Value = serde_json::from_slice(&f.payload).unwrap();
            assert!(v["tokens"].as_u64().unwrap() < 400, "{v}");
            break;
        }
    }
    ws.close(None).await.unwrap();
}

/// CAP-560: the polyglot gateway serves OpenAI Assistants (assistants, threads, messages, runs) and an MCP server (POST /mcp, JSON-RPC 2.0) as off-by-default dialect adapters that decode through the same neutral chat surface as /v1/chat/completions
#[tokio::test]
async fn cap560_polyglot_gateway_assistants_and_mcp() {
    let l = live("poly").await;
    // Off by default.
    let (st, v, _) = l.post("/v1/assistants", json!({"model": "tiny"})).await;
    assert_eq!(st, 404);
    assert_eq!(v["refused"], "dialect-disabled:openai-assistants");
    let (st, v, _) = l
        .post("/mcp", json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .await;
    assert_eq!(st, 404);
    assert_eq!(v["refused"], "dialect-disabled:mcp-server");
    let (_, v) = l.get("/v1/nexus/dialects").await;
    assert_eq!(v["adapters"].as_array().unwrap().len(), 5);
    for id in ["openai-assistants", "mcp-server"] {
        let (st, _, t) = l
            .post("/v1/nexus/dialects", json!({"adapter": id, "enable": true}))
            .await;
        assert_eq!(st, 200, "{t}");
    }
    // The neutral reference answer.
    let msgs = json!([{"role": "system", "content": "Be brief."}, {"role": "user", "content": "Hello world"}]);
    let (st, chat, t) = l
        .post(
            "/v1/chat/completions",
            json!({"model": "tiny", "messages": msgs, "max_tokens": 12, "temperature": 0.0}),
        )
        .await;
    assert_eq!(st, 200, "{t}");
    let reference = chat["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .to_string();

    // Assistants: create, thread, message, run, read back.
    let (st, a, t) = l
        .post(
            "/v1/assistants",
            json!({"model": "tiny", "instructions": "Be brief.", "name": "helper"}),
        )
        .await;
    assert_eq!(st, 200, "{t}");
    let aid = a["id"].as_str().unwrap();
    assert!(aid.starts_with("asst_"));
    assert_eq!(
        l.get(&format!("/v1/assistants/{aid}")).await.1["name"],
        "helper"
    );
    let (_, th, _) = l.post("/v1/threads", json!({})).await;
    let tid = th["id"].as_str().unwrap();
    let (st, _, _) = l
        .post(
            &format!("/v1/threads/{tid}/messages"),
            json!({"role": "user", "content": "Hello world"}),
        )
        .await;
    assert_eq!(st, 200);
    assert_eq!(
        l.post(
            &format!("/v1/threads/{tid}/messages"),
            json!({"role": "system", "content": "x"})
        )
        .await
        .0,
        400
    );
    let (st, run, t) = l
        .post(
            &format!("/v1/threads/{tid}/runs"),
            json!({"assistant_id": aid, "max_completion_tokens": 12, "temperature": 0.0}),
        )
        .await;
    assert_eq!(st, 200, "{t}");
    assert_eq!(run["status"], "completed", "{run}");
    let rid = run["id"].as_str().unwrap();
    assert_eq!(
        l.get(&format!("/v1/threads/{tid}/runs/{rid}")).await.1["status"],
        "completed"
    );
    let (_, list) = l.get(&format!("/v1/threads/{tid}/messages")).await;
    let newest = &list["data"][0];
    assert_eq!(newest["role"], "assistant");
    assert_eq!(
        newest["content"][0]["text"]["value"].as_str().unwrap(),
        reference,
        "Assistants answer == neutral chat answer"
    );
    assert_eq!(
        l.post("/v1/threads/thread_nope/runs", json!({"assistant_id": aid}))
            .await
            .0,
        404
    );

    // MCP: initialize, notification, tools/list, tools/call.
    let (st, v, _) = l.post("/mcp", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": xiv::MCP_PROTOCOL, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["protocolVersion"], xiv::MCP_PROTOCOL);
    assert_eq!(
        l.post(
            "/mcp",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .await
        .0,
        202
    );
    let (_, v, _) = l
        .post(
            "/mcp",
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["nexus_chat", "nexus_models"]);
    let (_, v, _) = l.post("/mcp", json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nexus_chat", "arguments": {"model": "tiny", "messages": msgs, "max_tokens": 12, "temperature": 0.0}}})).await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(
        v["result"]["content"][0]["text"].as_str().unwrap(),
        reference,
        "MCP answer == neutral chat answer"
    );
    let (_, v, _) = l.post("/mcp", json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nexus_models", "arguments": {}}})).await;
    assert!(v["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("tiny.nexus"));
    assert!(!v["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains(".nexus-xiv"));
    // JSON-RPC errors.
    assert_eq!(
        l.post("/mcp", json!({"jsonrpc": "1.0", "id": 5, "method": "ping"}))
            .await
            .1["error"]["code"],
        -32600
    );
    assert_eq!(
        l.post("/mcp", json!({"jsonrpc": "2.0", "id": 6, "method": "nope"}))
            .await
            .1["error"]["code"],
        -32601
    );
    assert_eq!(
        l.post(
            "/mcp",
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "rm"}})
        )
        .await
        .1["error"]["code"],
        -32602
    );
    // SECURITY: a foreign browser Origin is refused (MCP transport DNS-rebinding rule).
    let r =
        l.c.post(format!("{}/mcp", l.base))
            .header("origin", "https://evil.example")
            .json(&json!({"jsonrpc": "2.0", "id": 8, "method": "ping"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status().as_u16(), 403);
}
