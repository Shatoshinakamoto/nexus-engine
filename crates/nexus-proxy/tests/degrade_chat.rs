// =============================================================================
// File: crates/nexus-proxy/tests/degrade_chat.rs
// Purpose: CAP-440 through the running proxy: with NEXUS_DEGRADE_MODELS a chat whose model fails is
//          answered by the next model that fits, or from the memory store; without it the error
//          is passed on.
// Inputs/Outputs: loopback only; a stand-in upstream that fails for some model names.
// Security controls exercised: off by default; a model too large for the free RAM is not started
//          (CWE-400); the answer names what gave it. The switch is process-wide, so this file
//          holds exactly one test.
// Dependencies: the proxy's existing dev-dependencies.
// =============================================================================

use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::{EpisodicMemory, NexusStore};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

static TRIED: Mutex<Vec<String>> = Mutex::new(Vec::new());

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

/// (status, degraded header, body, models the upstream was asked for).
async fn ask(base: &str, path: &str) -> (u16, Option<String>, Value, Vec<String>) {
    TRIED.lock().unwrap().clear();
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&json!({"model": "big", "stream": false,
            "messages": [{"role": "user", "content": "how did we fix the port clash"}]}))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let by = r
        .headers()
        .get(nexus_proxy::degrade::DEGRADED_HEADER)
        .map(|v| v.to_str().unwrap().to_string());
    let body = r.json().await.unwrap_or(Value::Null);
    let tried = TRIED.lock().unwrap().clone();
    (status, by, body, tried)
}

/// CAP-440: a failing model hands the chat down the ladder, ending at the evidence store.
#[test]
fn cap440_failing_model_hands_the_chat_down() {
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let answer = |Json(v): Json<Value>| async move {
            let model = v["model"].as_str().unwrap_or("").to_string();
            TRIED.lock().unwrap().push(model.clone());
            if model == "small" {
                (
                    StatusCode::OK,
                    Json(json!({"model": model, "done": true,
                    "message": {"role": "assistant", "content": "from small"},
                    "choices": [{"index": 0, "finish_reason": "stop",
                        "message": {"role": "assistant", "content": "from small"}}]})),
                )
            } else {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "out of memory"})),
                )
            }
        };
        let tags = get(|| async {
            Json(json!({"models": [{"name": "huge:latest", "size": u64::MAX / 2}]}))
        });
        let upstream = serve(
            Router::new()
                .route("/api/chat", post(answer))
                .route("/v1/chat/completions", post(answer))
                .route("/api/tags", tags),
        )
        .await;
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        store
            .insert_memory(&EpisodicMemory {
                id: "m1".into(),
                session_id: "s".into(),
                content: "We fixed the port clash by moving the service to 8931.".into(),
                entry_type: "fact".into(),
                source_artifact_id: None,
                confidence: 1.0,
                embedding: None,
                created_at: 1,
            })
            .unwrap();
        let base = serve(build_router(AppState {
            config: ProxyConfig {
                ollama_url: upstream,
                ..ProxyConfig::default()
            },
            store,
            airlock: Arc::new(Airlock::with_threshold(250)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: None,
            vision_cache: Default::default(),
            runtime_tuning: Default::default(),
            offline_policy: Default::default(),
        }))
        .await;
        for path in ["/api/chat", "/v1/chat/completions"] {
            std::env::remove_var("NEXUS_DEGRADE_MODELS");
            let (status, by, _, tried) = ask(&base, path).await;
            assert_eq!(
                (status, by, tried),
                (502, None, vec!["big".to_string()]),
                "{path}"
            );

            // "huge" does not fit the free RAM and is never started (Linux reports it).
            std::env::set_var("NEXUS_DEGRADE_MODELS", "huge,small");
            let (status, by, body, tried) = ask(&base, path).await;
            assert_eq!(status, 200, "{path}: {body}");
            assert_eq!(by.as_deref(), Some("small"));
            if cfg!(target_os = "linux") {
                assert_eq!(tried, ["big", "small"]);
            }
            assert!(body.to_string().contains("from small"), "{body}");

            std::env::set_var("NEXUS_DEGRADE_MODELS", "other");
            let (status, by, body, tried) = ask(&base, path).await;
            assert_eq!((status, by.as_deref()), (200, Some("evidence")), "{body}");
            assert_eq!(tried, ["big", "other"]);
            assert!(body.to_string().contains("8931"), "{body}");
        }
    });
}
