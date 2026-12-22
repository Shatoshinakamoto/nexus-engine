// =============================================================================
// File: crates/nexus-proxy/src/routes/embed.rs
// Purpose: Embedding endpoint for nexus-proxy (Track 1 - Feature F-04).
// Security Controls:
//   - CWE-20 (Improper Input Validation)
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use nexus_store::compute_deterministic_embedding;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::ProxyError;
use crate::server::AppState;

/// Request payload for `POST /api/embed`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbedRequest {
    pub model: Option<String>,
    pub input: Option<Value>,
}

// Check the response structure before letting it enter a caller's embedding index.
// Shape checks alone cannot establish model identity or numerical quality.
fn valid_embeddings(value: &Value, expected: usize) -> bool {
    let Some(vectors) = value.get("embeddings").and_then(Value::as_array) else {
        return false;
    };
    if vectors.len() != expected || vectors.is_empty() {
        return false;
    }
    // Some clients consume the legacy capitalized alias first; reject a
    // contradictory alias rather than validating one vector set and exposing another.
    if let Some(alias) = value.get("Embeddings") {
        if alias != &value["embeddings"] {
            return false;
        }
    }
    let Some(first) = vectors[0].as_array().filter(|v| !v.is_empty()) else {
        return false;
    };
    let dims = first.len();
    vectors.iter().all(|vector| {
        vector.as_array().is_some_and(|entries| {
            entries.len() == dims
                && entries
                    .iter()
                    .all(|n| n.as_f64().is_some_and(f64::is_finite))
        })
    })
}

/// `POST /api/embed` handler.
pub async fn embed_handler(
    State(state): State<AppState>,
    Json(req): Json<EmbedRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let model = req.model.unwrap_or_else(|| "nomic-embed-text".to_string());

    // Extract input texts
    let input_texts: Vec<String> = match req.input {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(arr)) => arr
            .into_iter()
            .map(|v| match v {
                Value::String(s) => s,
                other => other.to_string(),
            })
            .collect(),
        Some(other) => vec![other.to_string()],
        None => vec!["nexus default query".to_string()],
    };

    if input_texts.is_empty() {
        return Err(ProxyError::BadRequest(
            "Embedding input must not be an empty array".to_string(),
        ));
    }

    if !state.config.mock_ollama {
        // A failed upstream request must never silently switch embedding spaces.
        let upstream_url = format!(
            "{}/api/embed",
            state.config.ollama_url.trim_end_matches('/')
        );
        let forward_body = json!({
            "model": model,
            "input": input_texts,
        });

        state.gate_upstream(&upstream_url).await?;
        let resp = state
            .http_client
            .post(&upstream_url)
            .json(&forward_body)
            .send()
            .await
            .map_err(|_| {
                ProxyError::Upstream("Ollama embedding service unavailable".to_string())
            })?;
        if !resp.status().is_success() {
            return Err(ProxyError::Upstream(format!(
                "Ollama embedding service returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val = resp.json::<Value>().await.map_err(|_| {
            ProxyError::Upstream("Ollama embedding service returned invalid JSON".to_string())
        })?;
        if !valid_embeddings(&val, input_texts.len()) {
            return Err(ProxyError::Upstream(
                "Ollama embedding service returned invalid embeddings".to_string(),
            ));
        }
        return Ok(Json(val));
    }

    // Deterministic offline mock embedding (L2-normalized float32 vector)
    let embeddings: Vec<Vec<f32>> = input_texts
        .iter()
        .map(|t| compute_deterministic_embedding(t, 64))
        .collect();

    Ok(Json(json!({
        "model": model,
        "nexus_execution_mode": "mock",
        "nexus_embedding_kind": "deterministic-feature-hash-64",
        "embeddings": embeddings,
        "Embeddings": embeddings,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FailureMemory, ProxyConfig, ToolCache, Verifier};
    use axum::{http::StatusCode, routing::post, Router};
    use nexus_airlock::Airlock;
    use nexus_store::NexusStore;
    use std::sync::Arc;

    fn test_state(mock_ollama: bool, url: String) -> AppState {
        AppState {
            config: ProxyConfig {
                mock_ollama,
                ollama_url: url,
                ..ProxyConfig::default()
            },
            store: Arc::new(NexusStore::open_in_memory().unwrap()),
            airlock: Arc::new(Airlock::with_threshold(250)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: None,
            vision_cache: Default::default(),
            runtime_tuning: Default::default(),
            offline_policy: Default::default(),
        }
    }

    fn request() -> EmbedRequest {
        EmbedRequest {
            model: Some("example".to_string()),
            input: Some(json!(["first", "second"])),
        }
    }

    async fn invoke(state: AppState) -> (StatusCode, Value) {
        let response = match embed_handler(State(state), Json(request())).await {
            Ok(response) => response.into_response(),
            Err(error) => error.into_response(),
        };
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 32768)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn fake_upstream(
        status: StatusCode,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new().route("/api/embed", post(move || async move { (status, body) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{address}"), task)
    }

    #[tokio::test]
    async fn live_embedding_passthrough_and_failures_are_never_mock_vectors() {
        let cases = [
            (
                StatusCode::OK,
                r#"{"model":"example","embeddings":[[1.0,2.0],[3.0,4.0]]}"#,
                true,
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"sensitive upstream detail"}"#,
                false,
            ),
            (StatusCode::OK, "not json", false),
            (StatusCode::OK, r#"{"error":"upstream failure"}"#, false),
            (StatusCode::OK, r#"{"embeddings":[[1.0,2.0]]}"#, false),
            (StatusCode::OK, r#"{"embeddings":[[1.0,2.0],[3.0]]}"#, false),
            (
                StatusCode::OK,
                r#"{"embeddings":[[1.0,2.0],[3.0,"bad"]]}"#,
                false,
            ),
            (
                StatusCode::OK,
                r#"{"embeddings":[[1,2],[3,4]],"Embeddings":[[9]]}"#,
                false,
            ),
        ];
        for (status, body, succeeds) in cases {
            let (url, task) = fake_upstream(status, body).await;
            let (response_status, result) = invoke(test_state(false, url)).await;
            task.abort();
            if succeeds {
                assert_eq!(response_status, StatusCode::OK);
                assert_eq!(result, serde_json::from_str::<Value>(body).unwrap());
                assert!(result.get("nexus_execution_mode").is_none());
            } else {
                assert_eq!(response_status, StatusCode::BAD_GATEWAY);
                assert!(result.get("embeddings").is_none());
                assert!(!result.to_string().contains("sensitive upstream detail"));
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let (status, result) = invoke(test_state(false, url)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(result.get("embeddings").is_none());
    }

    #[tokio::test]
    async fn empty_embedding_batch_is_rejected_in_both_modes() {
        for mock in [false, true] {
            let request = EmbedRequest {
                model: Some("example".to_string()),
                input: Some(json!([])),
            };
            let result = embed_handler(
                State(test_state(mock, "http://127.0.0.1:1".to_string())),
                Json(request),
            )
            .await;
            assert!(matches!(result, Err(ProxyError::BadRequest(_))));
        }
    }

    #[tokio::test]
    async fn mock_embeddings_are_explicitly_labeled() {
        let (status, result) = invoke(test_state(true, "http://127.0.0.1:1".to_string())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["nexus_execution_mode"], "mock");
        assert_eq!(
            result["nexus_embedding_kind"],
            "deterministic-feature-hash-64"
        );
        assert_eq!(result["embeddings"].as_array().unwrap().len(), 2);
        assert_eq!(result["embeddings"][0].as_array().unwrap().len(), 64);
    }
}
