//! File: crates/nexus-router9/tests/nti21_cooldown.rs
//!
//! Purpose: `NTI-21` gate for the one router gap the feature diff picked to build: a member that answers HTTP 429
//! (rate limited) or 503 is cooled down for the time its `Retry-After` header names (capped), so the next requests
//! go straight to the fallback member instead of hitting the limited provider again first. OmniRoute, FreeLLMAPI and
//! LiteLLM all do this; 9router and the NEXUS port before `NTI-21` retried the limited member on every request.
//! Measures, on one fallback combo [limited, healthy] and 20 requests: how many times the limited upstream is hit,
//! and how many requests still succeed. Also checks that a cooled member is still tried as a last resort and that
//! the cooldown expires.
//! Inputs: none from outside; two local loopback test upstreams speak the OpenAI streaming wire format.
//! Security: loopback only; the router's own validation (base URL, sizes) is used unchanged; no secrets.
//! Dependencies: tokio, axum, reqwest, serde_json (already workspace dependencies of the crate).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use nexus_router9::{build_router, AppState, Config};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Counters of the fake upstreams: hits on the limited one and on the healthy one.
#[derive(Default)]
struct Hits {
    limited: AtomicUsize,
    healthy: AtomicUsize,
    /// When set, the limited upstream answers normally (used to show the cooldown ends).
    recovered: std::sync::atomic::AtomicBool,
}

fn sse_ok(text: &str) -> Response {
    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"role":"assistant","content":text}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
    );
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

async fn limited(State(h): State<Arc<Hits>>) -> Response {
    h.limited.fetch_add(1, Ordering::SeqCst);
    if h.recovered.load(Ordering::SeqCst) {
        return sse_ok("from limited");
    }
    let mut hm = HeaderMap::new();
    hm.insert("retry-after", "2".parse().unwrap());
    (
        StatusCode::TOO_MANY_REQUESTS,
        hm,
        r#"{"error":{"message":"rate limit reached"}}"#,
    )
        .into_response()
}

async fn healthy(State(h): State<Arc<Hits>>) -> Response {
    h.healthy.fetch_add(1, Ordering::SeqCst);
    sse_ok("from healthy")
}

/// Starts the two fake upstreams and the router; returns (router base URL, hit counters).
async fn start(healthy_enabled: bool, cooldown_max_s: u64) -> (String, Arc<Hits>) {
    let hits = Arc::new(Hits::default());
    let up = Router::new()
        .route("/limited/chat/completions", post(limited))
        .route("/healthy/chat/completions", post(healthy))
        .with_state(hits.clone());
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ua = ul.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ul, up).await.unwrap() });
    let cfg = json!({
        "providers": [
            {"id":"limited","format":"openai","base_url":format!("http://{ua}/limited")},
            {"id":"healthy","format":"openai","base_url":format!("http://{ua}/healthy"),"enabled":healthy_enabled}
        ],
        "combos": [{"name":"c","strategy":"fallback","models":["limited/m","healthy/m"]}],
        "settings": {"cooldown_max_s": cooldown_max_s}
    });
    let cfg = Config::from_json(&cfg.to_string()).expect("config");
    let app = build_router(AppState::new(cfg, None));
    let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ra = rl.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(rl, app).await.unwrap() });
    (format!("http://{ra}"), hits)
}

async fn ask(base: &str) -> (u16, String) {
    let r = nexus_tls::http_client()
        .post(format!("{base}/v1/chat/completions"))
        .json(&json!({"model":"c","stream":false,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap();
    let code = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (
        code,
        v.pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    )
}

/// The measured gate: 20 requests, limited member first. Before NTI-21: 20 hits on the limited upstream.
#[tokio::test]
async fn rate_limited_member_is_cooled_down() {
    let (base, hits) = start(true, 300).await;
    let mut ok = 0;
    for _ in 0..20 {
        let (code, text) = ask(&base).await;
        if code == 200 && text == "from healthy" {
            ok += 1;
        }
    }
    let lim = hits.limited.load(Ordering::SeqCst);
    eprintln!(
        "NTI21_GATE requests=20 ok={ok} limited_hits={lim} healthy_hits={}",
        hits.healthy.load(Ordering::SeqCst)
    );
    assert_eq!(ok, 20, "every request still succeeds through the fallback");
    assert_eq!(
        lim, 1,
        "the limited member is hit once, then cooled down for Retry-After"
    );

    // After Retry-After (2 s) the member is tried first again.
    hits.recovered.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
    let (code, text) = ask(&base).await;
    assert_eq!(
        (code, text.as_str()),
        (200, "from limited"),
        "cooldown ends after Retry-After"
    );
}

/// Baseline (the router before `NTI-21`, same as `cooldown_max_s: 0`): the limited member is hit on every request.
#[tokio::test]
async fn baseline_without_cooldown_hits_limited_member_every_time() {
    let (base, hits) = start(true, 0).await;
    let mut ok = 0;
    for _ in 0..20 {
        if ask(&base).await.0 == 200 {
            ok += 1;
        }
    }
    let lim = hits.limited.load(Ordering::SeqCst);
    eprintln!("NTI21_BASELINE requests=20 ok={ok} limited_hits={lim}");
    assert_eq!((ok, lim), (20, 20));
}

/// A cooled member stays in the list as a last resort: with no other member up, it is still tried.
#[tokio::test]
async fn cooled_member_is_still_last_resort() {
    let (base, hits) = start(false, 300).await;
    let _ = ask(&base).await; // 429 -> cooled
    let _ = ask(&base).await; // only member left: tried again rather than refusing without trying
    assert_eq!(hits.limited.load(Ordering::SeqCst), 2);
}
