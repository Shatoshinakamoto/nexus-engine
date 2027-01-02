//! File: crates/nexus-router9/tests/eco_ref_spending.rs
//!
//! Purpose: ECO-REF-06..10 through the real HTTP routes: app keys, their models and speed, spending limits that hand
//! over to a free model, the spending record, and a rest for a member that keeps failing.
//! Inputs: none from outside; loopback test providers speak the OpenAI streaming format.
//! Security: test-only code (NIST SP 800-218 PW.8); keys are made for each run. Covers CWE-306, CWE-863, CWE-770.
//! Dependencies: tokio, axum, reqwest, serde_json (dependencies of the crate).

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use nexus_router9::spend::{key_hash, new_key};
use nexus_router9::{build_router, AppState, Config};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Answers with the provider's name. When asked for a count it reports 1,000,000 tokens in and out in a last frame, as
/// OpenAI does; `old` refuses that question and `broken` always fails.
async fn provider(who: String, body: Value, broken_hits: Arc<AtomicUsize>) -> Response {
    let count = body["stream_options"]["include_usage"] == true;
    if who == "old" && count {
        return (
            StatusCode::BAD_REQUEST,
            r#"{"error":{"message":"unknown field stream_options"}}"#,
        )
            .into_response();
    }
    if who == "broken" {
        broken_hits.fetch_add(1, Ordering::SeqCst);
        return (StatusCode::INTERNAL_SERVER_ERROR, "no").into_response();
    }
    let usage =
        json!({"choices":[],"usage":{"prompt_tokens":1_000_000,"completion_tokens":1_000_000}});
    let body = format!(
        "data: {}\n\ndata: {}\n\n{}data: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"role":"assistant","content":who}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
        if count {
            format!("data: {usage}\n\n")
        } else {
            String::new()
        }
    );
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

async fn start(extra: Value) -> (String, Arc<AtomicUsize>) {
    let broken = Arc::new(AtomicUsize::new(0));
    let hits = broken.clone();
    let up = serve(Router::new().route(
        "/:who/chat/completions",
        post(move |Path(w): Path<String>, Json(b): Json<Value>| provider(w, b, hits.clone())),
    ))
    .await;
    let p = |id: &str| json!({"id": id, "format": "openai", "base_url": format!("{up}/{id}")});
    let mut cfg = json!({
        "providers": [p("paid"), p("free"), p("broken"), p("old")],
        "combos": [
            {"name": "c", "strategy": "fallback", "models": ["paid/m", "free/m"]},
            {"name": "b", "strategy": "fallback", "models": ["broken/m", "free/m"]},
            {"name": "cheap", "strategy": "lowest-cost", "models": ["paid/m", "free/m"]}
        ],
        "prices": {"paid/*": {"in": 1.0, "out": 2.0}, "old/*": {"in": 1.0, "out": 1.0}}
    });
    for (k, v) in extra.as_object().unwrap() {
        cfg[k] = v.clone();
    }
    let cfg = Config::from_json(&cfg.to_string()).unwrap();
    (serve(build_router(AppState::new(cfg, None))).await, broken)
}

async fn ask(base: &str, key: &str, model: &str) -> (u16, String) {
    let r = reqwest::Client::new()
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(key)
        .json(&json!({"model": model, "messages": [{"role": "user", "content": "hello"}]}))
        .send()
        .await
        .unwrap();
    let code = r.status().as_u16();
    let v: Value = r.json().await.unwrap();
    (
        code,
        v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    )
}

async fn get(base: &str, path: &str, key: &str) -> Value {
    reqwest::Client::new()
        .get(format!("{base}{path}"))
        .bearer_auth(key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_app_key_limits_models_speed_and_money() {
    let (app, other) = (new_key().unwrap(), new_key().unwrap());
    let (base, _) = start(json!({
        "clients": [
            {"name": "app", "key_sha256": key_hash(&app), "models": ["c"], "per_minute": 3},
            {"name": "other", "key_sha256": key_hash(&other)}
        ],
        "budgets": [{"scope": "client:app", "usd": 5.0, "period": "day"}]
    }))
    .await;
    assert_eq!(ask(&base, "", "c").await.0, 401);
    assert_eq!(ask(&base, "r9-guess", "c").await.0, 401);
    assert_eq!(ask(&base, &app, "paid/m").await.0, 403);
    let ids: Vec<String> = get(&base, "/v1/models", &app).await["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().into())
        .collect();
    assert_eq!(ids, ["c"]);

    // One call costs $3. After two the limit of $5 is passed and the free model takes over.
    assert_eq!(ask(&base, &app, "c").await, (200, "paid".into()));
    assert_eq!(ask(&base, &app, "c").await, (200, "paid".into()));
    assert_eq!(ask(&base, &app, "c").await, (200, "free".into()));
    assert_eq!(ask(&base, &app, "c").await.0, 429);
    // Another app is not held back by it.
    assert_eq!(ask(&base, &other, "c").await, (200, "paid".into()));

    let s = get(&base, "/api/spend", "").await;
    assert_eq!(s["budgets"][0]["spent"], 6.0);
    let day = &s["days"][s["today"].as_str().unwrap()];
    assert_eq!(day["app"]["paid/m"]["calls"], 2);
    assert_eq!(day["app"]["free/m"]["usd"], 0.0);
    assert_eq!(day["other"]["paid/m"]["usd"], 3.0);
}

#[tokio::test]
async fn a_member_that_keeps_failing_rests() {
    let (base, broken) = start(json!({})).await;
    for _ in 0..6 {
        assert_eq!(ask(&base, "", "b").await, (200, "free".into()));
    }
    assert_eq!(
        broken.load(Ordering::SeqCst),
        3,
        "after three failures in a row the member goes last"
    );
}

#[tokio::test]
async fn a_server_that_cannot_count_still_answers_and_is_estimated() {
    let (base, _) = start(json!({})).await;
    assert_eq!(ask(&base, "", "old/m").await, (200, "old".into()));
    let s = get(&base, "/api/spend", "").await;
    let row = &s["days"][s["today"].as_str().unwrap()][""]["old/m"];
    assert!(
        row["tokens_in"].as_u64().unwrap() > 0 && row["usd"].as_f64().unwrap() > 0.0,
        "{row}"
    );
}

#[tokio::test]
async fn lowest_cost_takes_the_free_model() {
    let (base, _) = start(json!({})).await;
    assert_eq!(ask(&base, "", "cheap").await, (200, "free".into()));
}
