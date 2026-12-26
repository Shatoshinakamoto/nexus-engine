// =============================================================================
// File: crates/nexus-proxy/tests/alr2_registered_engines.rs
// Purpose: ALR-2 end-to-end tests: N registered engines from operator config
//          (`NEXUS_REGISTERED_ENGINES`), model routing with bearer token auth,
//          Ollama/runtime fallback preservation, SSRF rejection, and bounded
//          502 handling when a registered engine misbehaves.
// Security controls:
//   - SSRF host/scheme rejection (CWE-918, OWASP A10).
//   - Bearer token scoping per registered engine (CWE-287, NIST IA-2).
//   - Bounded upstream error bodies on 502 responses (CWE-400, CWE-209).
// =============================================================================

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::NexusStore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

struct EnvGuard {
    prev: Option<String>,
}

impl EnvGuard {
    fn set(val: Option<&str>) -> Self {
        let prev = std::env::var("NEXUS_REGISTERED_ENGINES").ok();
        match val {
            Some(v) => std::env::set_var("NEXUS_REGISTERED_ENGINES", v),
            None => std::env::remove_var("NEXUS_REGISTERED_ENGINES"),
        }
        Self { prev }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("NEXUS_REGISTERED_ENGINES", v),
            None => std::env::remove_var("NEXUS_REGISTERED_ENGINES"),
        }
    }
}

async fn spawn_mock_engine(expected_token: Option<&str>, reply_tag: &str, fail: bool) -> String {
    #[derive(Clone)]
    struct Cfg {
        token: Option<String>,
        tag: String,
        fail: bool,
    }
    async fn handle_chat(
        State(cfg): State<Cfg>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        if let Some(tok) = &cfg.token {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != format!("Bearer {tok}") {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "missing bearer"})),
                );
            }
        }
        if cfg.fail {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "engine failure"})),
            );
        }
        let model = body["model"].as_str().unwrap_or("");
        (
            StatusCode::OK,
            Json(json!({
                "model": model,
                "message": {"role": "assistant", "content": format!("served-by-{}", cfg.tag)},
                "done": true
            })),
        )
    }
    async fn handle_tags(State(cfg): State<Cfg>) -> Json<Value> {
        Json(json!({"models": [{"name": format!("{}-default", cfg.tag)}]}))
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/api/chat", post(handle_chat))
        .route("/api/tags", get(handle_tags))
        .with_state(Cfg {
            token: expected_token.map(str::to_string),
            tag: reply_tag.to_string(),
            fail,
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn proxy_router(ollama_url: &str) -> Router {
    let store = Arc::new(NexusStore::open_in_memory().unwrap());
    let state = AppState {
        config: ProxyConfig {
            ollama_url: ollama_url.to_string(),
            mock_ollama: false,
            ..Default::default()
        },
        store,
        airlock: Arc::new(Airlock::with_threshold(250)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::default()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
        mcp_gateway: None,
        vision_cache: Arc::new(RwLock::new(HashMap::new())),
        runtime_tuning: Arc::new(RwLock::new(Default::default())),
        offline_policy: Arc::new(RwLock::new(Default::default())),
    };
    build_router(state)
}

#[tokio::test]
async fn alr2_registered_engines_route_models_refuse_ssrf_and_isolate_failures() {
    let _lock = ENV_LOCK.lock().await;

    let ollama_url = spawn_mock_engine(None, "ollama", false).await;
    let vllm_url = spawn_mock_engine(Some("tok-eng-1"), "vllm", false).await;
    let broken_url = spawn_mock_engine(None, "broken", true).await;

    let cfg = json!([
        {"label": "local-vllm", "url": vllm_url, "token": "tok-eng-1", "models": ["custom-coder-7b"]},
        {"label": "bad-engine", "url": broken_url, "models": ["broken-model"]}
    ])
    .to_string();
    let _env = EnvGuard::set(Some(&cfg));

    let app = proxy_router(&ollama_url);

    // 1. /api/tags includes registered models alongside Ollama's
    let tags_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/tags")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tags_res.status(), StatusCode::OK);
    let tags: Value = serde_json::from_slice(
        &axum::body::to_bytes(tags_res.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    let names: Vec<&str> = tags["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["name"].as_str())
        .collect();
    assert!(names.contains(&"custom-coder-7b"));
    assert!(names.contains(&"ollama-default"));

    // 1b. /v1/models lists the same models, without the engine's address or token
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/models")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_res.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    let ids: Vec<&str> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert_eq!(ids, ["custom-coder-7b", "broken-model", "ollama-default"]);
    assert_eq!(list["data"][0]["owned_by"], "registered-engine");
    assert!(!list.to_string().contains("tok-eng-1"));
    assert!(!list.to_string().contains("127.0.0.1"));

    // 2. Registered model routes to local-vllm with bearer auth
    let chat_reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "model": "custom-coder-7b",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat_reg.status(), StatusCode::OK);
    assert_eq!(chat_reg.headers()["x-nexus-upstream"], "registered");
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(chat_reg.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["message"]["content"], "served-by-vllm");

    // 3. Ollama model still routes to Ollama
    let chat_ol = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "model": "ollama-default",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat_ol.status(), StatusCode::OK);
    assert_eq!(chat_ol.headers()["x-nexus-upstream"], "ollama");

    // 4. Misbehaving registered engine fails closed as 502 without breaking other engines
    let chat_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "model": "broken-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat_bad.status(), StatusCode::BAD_GATEWAY);

    // 5. Non-loopback SSRF registered engine URL fails closed
    drop(_env);
    let ssrf = json!([
        {"label": "ssrf", "url": "http://169.254.169.254/latest", "models": ["evil"]}
    ])
    .to_string();
    let _ssrf_env = EnvGuard::set(Some(&ssrf));
    let chat_ssrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "model": "evil",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chat_ssrf.status(), StatusCode::BAD_GATEWAY);
}
