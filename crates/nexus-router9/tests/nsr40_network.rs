//! File: crates/nexus-router9/tests/nsr40_network.rs
//!
//! Purpose: NSR-40..42 gate (nexus-p2p-network docs/features/network-selection-and-9router-plan.md). A provider
//! marked `network: true` is a nexus-p2p-network gateway: a model written `model#selector` reaches the gateway as
//! the bare model name plus `X-P2P-*` routing headers, the provider's saved default selector applies when the
//! model names none, a bad selector is refused before anything is sent, and the warm pool refuses network models.
//! Inputs: none from outside; one loopback fake gateway records the model and headers it receives.
//! Security: loopback only; checks that hostile selectors never reach the wire (CWE-113, CWE-20; NIST SI-10).
//! Dependencies: tokio, axum, reqwest, serde_json (already dependencies of the crate).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use nexus_router9::{build_router, AppState, Config};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// What the fake gateway saw: (model, X-P2P-* headers sorted).
type Seen = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

async fn gateway(State(seen): State<Seen>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    let mut p2p: Vec<(String, String)> = h
        .iter()
        .filter(|(k, _)| k.as_str().starts_with("x-p2p-"))
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    p2p.sort();
    seen.lock()
        .unwrap()
        .push((b["model"].as_str().unwrap_or("").to_string(), p2p));
    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"role":"assistant","content":"from the network"}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
    );
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

async fn start() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let up = Router::new()
        .route("/v1/chat/completions", post(gateway))
        .with_state(seen.clone());
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ua = ul.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ul, up).await.unwrap() });
    let cfg = json!({
        "providers": [
            {"id":"nexus-p2p","format":"openai","base_url":format!("http://{ua}/v1"),
             "network": true, "network_defaults": "trust=trusted"}
        ]
    });
    let cfg = Config::from_json(&cfg.to_string()).expect("config");
    let app = build_router(AppState::new(cfg, None));
    let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ra = rl.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(rl, app).await.unwrap() });
    (format!("http://{ra}"), seen)
}

async fn ask(base: &str, model: &str) -> (u16, String) {
    let r = nexus_tls::http_client()
        .post(format!("{base}/v1/chat/completions"))
        .json(&json!({"model":model,"stream":false,"messages":[{"role":"user","content":"hello"}]}))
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

fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = v
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    out.sort();
    out
}

#[tokio::test]
async fn selector_becomes_gateway_headers() {
    let (base, seen) = start().await;
    let (code, text) = ask(
        &base,
        "nexus-p2p/qwen2.5:7b#tier=apex|mid,engine=nexus-native",
    )
    .await;
    assert_eq!((code, text.as_str()), (200, "from the network"));
    let (code, _) = ask(&base, "nexus-p2p/qwen2.5:7b").await;
    assert_eq!(code, 200);
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 2);
    assert_eq!(
        got[0].0, "qwen2.5:7b",
        "the selector never reaches the body"
    );
    assert_eq!(
        got[0].1,
        pairs(&[
            ("x-p2p-engine-policy", "nexus-native"),
            ("x-p2p-route", "custom:apex/nexus-native,mid/nexus-native"),
            ("x-p2p-trust", "trusted"),
        ])
    );
    // No selector on the model: the provider default still applies.
    assert_eq!(got[1].0, "qwen2.5:7b");
    assert_eq!(got[1].1, pairs(&[("x-p2p-trust", "trusted")]));
}

#[tokio::test]
async fn bad_selector_is_refused_before_sending() {
    let (base, seen) = start().await;
    let (code, _) = ask(&base, "nexus-p2p/m#tier=a,route=climb-up").await;
    assert_ne!(code, 200);
    let (code, _) = ask(&base, "nexus-p2p/m#engine=gpu").await;
    assert_ne!(code, 200);
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing reached the gateway"
    );
}

#[test]
fn config_rules_for_network_providers() {
    // A network gateway speaks the OpenAI format.
    let bad = json!({"providers":[{"id":"n","format":"ollama","base_url":"http://127.0.0.1:1","network":true}]});
    assert!(Config::from_json(&bad.to_string()).is_err());
    // The default selector must parse.
    let bad = json!({"providers":[{"id":"n","format":"openai","base_url":"http://127.0.0.1:1/v1","network":true,"network_defaults":"trust=root"}]});
    assert!(Config::from_json(&bad.to_string()).is_err());
    // NSR-42: the warm pool refuses network models.
    let bad = json!({
        "providers":[{"id":"n","format":"openai","base_url":"http://127.0.0.1:1/v1","network":true}],
        "pool": {"enabled": true, "members": [{"model":"n/qwen2.5:7b","role":"lead","num_ctx":8192}]}
    });
    let e = Config::from_json(&bad.to_string()).unwrap_err();
    assert!(e.0.contains("network model"), "{}", e.0);
    // A plain OpenAI provider is unchanged and does not save the new keys.
    let ok = json!({"providers":[{"id":"o","format":"openai","base_url":"http://127.0.0.1:1/v1"}]});
    let c = Config::from_json(&ok.to_string()).unwrap();
    let back = serde_json::to_value(&c).unwrap();
    assert!(back["providers"][0].get("network").is_none());
}
