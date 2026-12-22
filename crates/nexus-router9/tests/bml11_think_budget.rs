//! File: crates/nexus-router9/tests/bml11_think_budget.rs
//!
//! Purpose: `BML-11` checks over real HTTP that the router hands a client's thinking budget on to a local upstream in
//! the `x-nexus-think-budget` header, and only there. The router (bound to loopback) stands in front of a scripted
//! server that speaks both the Ollama and the OpenAI chat format and records the header and the reply limit it got.
//! Covers the four client dialects (Anthropic `thinking.budget_tokens`, Gemini `thinkingBudget`, and NEXUS's own
//! `nexus_max_think_tokens` on the chat and the Responses route), the room kept for the answer when the router lowers
//! the reply limit, budgets that are no caps (off, "model decides", broken), and the providers that must not get the
//! header (one with an API key, one in the P2P network).
//! Inputs: none from outside; everything listens on 127.0.0.1 with OS-chosen ports.
//! Security: loopback only; the API key is a fixed dummy value (no secret in the source) in a variable that only this
//! file uses. Checks CWE-20 (a broken value of NEXUS's own field is refused before anything is sent upstream) and
//! CWE-200 (a provider with a key gets no NEXUS header).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
//!
//! Dependencies: tokio, axum, reqwest (through nexus-tls), serde_json (workspace dependencies of the crate).

use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_router9::{build_router, AppState, Config};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// The header under test, spelled out so that a renamed constant on either side shows up here.
const HEADER: &str = "x-nexus-think-budget";

/// Name of the variable that holds the dummy API key of the provider `keyed`.
const KEY_ENV: &str = "NEXUS_TEST_BML11_KEY";

/// One chat request as the scripted server saw it: every value of the header, and the reply limit in the body.
#[derive(Clone, Debug, PartialEq)]
struct Call {
    budget: Vec<String>,
    limit: Option<u64>,
}

/// The chat requests that reached the scripted server, oldest first.
#[derive(Default)]
struct Seen(Mutex<Vec<Call>>);

impl Seen {
    fn note(&self, headers: &HeaderMap, limit: Option<u64>) {
        let budget = headers
            .get_all(HEADER)
            .iter()
            .map(|v| v.to_str().unwrap_or("?").to_string())
            .collect();
        self.0.lock().unwrap().push(Call { budget, limit });
    }
    /// Takes everything recorded so far.
    fn take(&self) -> Vec<Call> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// Scripted Ollama chat: two NDJSON lines.
async fn ollama_chat(
    State(seen): State<Arc<Seen>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> String {
    seen.note(&headers, req["options"]["num_predict"].as_u64());
    format!(
        "{}\n{}\n",
        json!({"message":{"role":"assistant","content":"done"},"done":false}),
        json!({"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":1})
    )
}

/// Scripted OpenAI-style chat: one SSE answer.
async fn openai_chat(
    State(seen): State<Arc<Seen>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    seen.note(&headers, req["max_tokens"].as_u64());
    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"role":"assistant","content":"done"}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
    );
    ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response()
}

/// Starts the scripted server and the router; returns (router base URL, what the server saw).
/// Providers: `local` (Ollama format), `capped` (the same with `max_output_tokens`), `v1` (OpenAI format),
/// `keyed` (OpenAI format with an API key) and `p2p` (a network gateway).
async fn start() -> (String, Arc<Seen>) {
    // A dummy value in a variable of this file only; the same value in every test, so the order does not matter.
    std::env::set_var(KEY_ENV, "dummy");
    let seen = Arc::new(Seen::default());
    let up = Router::new()
        .route("/api/chat", post(ollama_chat))
        .route("/v1/chat/completions", post(openai_chat))
        .route(
            "/api/show",
            post(|| async {
                Json(json!({"capabilities":["completion"],"model_info":{"q.context_length":32768}}))
            }),
        )
        .route(
            "/api/ps",
            get(|| async { Json(json!({"models":[{"name":"m","context_length":32768}]})) }),
        )
        .route(
            "/api/generate",
            post(|| async { Json(json!({"done":true})) }),
        )
        .with_state(seen.clone());
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ua = ul.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ul, up).await.unwrap() });
    let cfg = json!({"providers":[
        {"id":"local","format":"ollama","base_url":format!("http://{ua}")},
        {"id":"capped","format":"ollama","base_url":format!("http://{ua}"),"max_output_tokens":4096},
        {"id":"v1","format":"openai","base_url":format!("http://{ua}/v1"),"max_output_tokens":4096},
        {"id":"keyed","format":"openai","base_url":format!("http://{ua}/v1"),"key_env":KEY_ENV},
        {"id":"p2p","format":"openai","base_url":format!("http://{ua}/v1"),"network":true},
    ]});
    let cfg = Config::from_json(&cfg.to_string()).expect("config");
    let app = build_router(AppState::new(cfg, None));
    let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ra = rl.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(rl, app).await.unwrap() });
    (format!("http://{ra}"), seen)
}

/// Sends one request to the router and returns (status, answer text).
async fn send(url: String, body: &Value) -> (u16, String) {
    // SECURITY: the local-only client; a proxy setting on the test machine cannot redirect these requests (CWE-441).
    let r = nexus_tls::LocalClient::new(|b| b)
        .expect("local client")
        .post(url)
        .expect("a loopback address")
        .json(body)
        .send()
        .await
        .expect("the router answers");
    let status = r.status().as_u16();
    (status, r.text().await.unwrap_or_default())
}

/// The one chat request that reached the scripted server for `body`.
async fn upstream_call(base: &str, seen: &Seen, path: &str, body: &Value) -> Call {
    let (status, text) = send(format!("{base}{path}"), body).await;
    assert_eq!(status, 200, "{path}: {text}");
    let mut calls = seen.take();
    assert_eq!(calls.len(), 1, "one request upstream for {path}: {calls:?}");
    calls.remove(0)
}

fn call(budget: Option<u64>, limit: Option<u64>) -> Call {
    Call {
        budget: budget.iter().map(u64::to_string).collect(),
        limit,
    }
}

/// An Anthropic request with this `thinking` field and reply limit.
fn claude(model: &str, max_tokens: u64, thinking: Value) -> Value {
    json!({"model": model, "max_tokens": max_tokens, "thinking": thinking,
           "messages":[{"role":"user","content":"hi"}]})
}

#[tokio::test]
async fn a_claude_style_budget_reaches_both_local_formats() {
    let (base, seen) = start().await;
    let on = |n: u64| json!({"type":"enabled","budget_tokens":n});
    for model in ["local/m", "v1/m"] {
        // The client's own numbers fit, so they go through as they are.
        let c = upstream_call(&base, &seen, "/v1/messages", &claude(model, 2000, on(1024))).await;
        assert_eq!(c, call(Some(1024), Some(2000)), "{model}");
    }
    for model in ["capped/m", "v1/m"] {
        // 32,000 tokens asked, 4,096 served: a quarter of the reply stays for the answer.
        let c = upstream_call(
            &base,
            &seen,
            "/v1/messages",
            &claude(model, 32_000, on(31_999)),
        )
        .await;
        assert_eq!(c, call(Some(3072), Some(4096)), "{model}");
    }
    // No budget, or one that is no cap: no header, and the request is served as before.
    for thinking in [
        Value::Null,
        json!({"type":"disabled"}),
        json!({"type":"adaptive"}),
        json!({"type":"enabled"}),
        json!({"type":"enabled","budget_tokens":0}),
        json!({"type":"enabled","budget_tokens":-5}),
        json!({"type":"enabled","budget_tokens":"1024\r\nx-evil: 1"}),
    ] {
        let c = upstream_call(
            &base,
            &seen,
            "/v1/messages",
            &claude("local/m", 2000, thinking.clone()),
        )
        .await;
        assert_eq!(c, call(None, Some(2000)), "{thinking}");
    }
}

#[tokio::test]
async fn a_gemini_budget_goes_through_and_dynamic_or_off_does_not() {
    let (base, seen) = start().await;
    let ask = |config: Value| json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}], "generationConfig": config});
    let path = "/v1beta/models/v1/m:generateContent";
    // What Gemini CLI 0.73.0 sends: a budget and no reply limit. The runtime then keeps the room for the answer.
    let c = upstream_call(
        &base,
        &seen,
        path,
        &ask(json!({"thinkingConfig":{"includeThoughts":true,"thinkingBudget":8192}})),
    )
    .await;
    assert_eq!(c, call(Some(8192), None));
    // The Ollama format always carries a reply limit, which the router chose here, so the router keeps the room.
    let c = upstream_call(
        &base,
        &seen,
        "/v1beta/models/capped/m:generateContent",
        &ask(json!({"thinkingConfig":{"thinkingBudget":8192}})),
    )
    .await;
    assert_eq!(c, call(Some(3072), Some(4096)));
    // -1 lets the model decide and 0 switches thinking off: neither is a number of tokens to stop at.
    for budget in [json!(-1), json!(0), json!("8192"), Value::Null] {
        let c = upstream_call(
            &base,
            &seen,
            path,
            &ask(json!({"thinkingConfig":{"thinkingBudget":budget}})),
        )
        .await;
        assert_eq!(c, call(None, None), "{budget}");
    }
}

#[tokio::test]
async fn nexus_own_field_works_on_the_openai_routes_and_a_broken_value_is_refused() {
    let (base, seen) = start().await;
    let chat = |cap: Value| json!({"model":"local/m","max_tokens":900,"nexus_max_think_tokens":cap,"messages":[{"role":"user","content":"hi"}]});
    let c = upstream_call(&base, &seen, "/v1/chat/completions", &chat(json!(64))).await;
    assert_eq!(c, call(Some(64), Some(900)));
    for none in [json!(0), Value::Null] {
        let c = upstream_call(&base, &seen, "/v1/chat/completions", &chat(none)).await;
        assert_eq!(c, call(None, Some(900)));
    }
    let responses = |cap: Value| json!({"model":"local/m","input":"hi","max_output_tokens":900,"nexus_max_think_tokens":cap});
    let c = upstream_call(&base, &seen, "/v1/responses", &responses(json!(64))).await;
    assert_eq!(c.budget, ["64"]);
    // SECURITY: a value the runtime would refuse is refused here, before a model is chosen or loaded (CWE-20).
    for bad in [
        json!(-1),
        json!(1.5),
        json!("64"),
        json!(16_385),
        json!([64]),
    ] {
        for (path, body) in [
            ("/v1/chat/completions", chat(bad.clone())),
            ("/v1/responses", responses(bad.clone())),
        ] {
            let (status, text) = send(format!("{base}{path}"), &body).await;
            assert_eq!(status, 400, "{path} {bad}: {text}");
            assert!(text.contains("nexus_max_think_tokens"), "{text}");
        }
    }
    assert_eq!(seen.take(), [], "nothing was sent upstream");
}

#[tokio::test]
async fn a_provider_with_a_key_or_in_the_network_gets_no_nexus_header() {
    let (base, seen) = start().await;
    let on = json!({"type":"enabled","budget_tokens":1024});
    // SECURITY: a cloud provider learns nothing about the client's NEXUS setup (CWE-200).
    for model in ["keyed/m", "p2p/m"] {
        let c = upstream_call(
            &base,
            &seen,
            "/v1/messages",
            &claude(model, 2000, on.clone()),
        )
        .await;
        assert_eq!(c, call(None, Some(2000)), "{model}");
    }
}
