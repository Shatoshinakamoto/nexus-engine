// =============================================================================
// File: crates/nexus-proxy/src/routes/tags.rs
// Purpose: Tags / Model listing endpoint for nexus-proxy (Track 1 - Feature F-04).
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::{json, Value};

use crate::error::ProxyError;
use crate::server::AppState;

/// `GET /api/tags` handler.
pub async fn tags_handler(State(state): State<AppState>) -> Result<impl IntoResponse, ProxyError> {
    if !state.config.mock_ollama {
        let upstream_url = format!("{}/api/tags", state.config.ollama_url.trim_end_matches('/'));
        let resp = state.http_client.get(&upstream_url).send().await.map_err(|_| {
            ProxyError::Upstream("Ollama model catalog service unavailable".to_string())
        })?;
        if !resp.status().is_success() {
            return Err(ProxyError::Upstream(format!(
                "Ollama model catalog service returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val = resp.json::<Value>().await.map_err(|_| {
            ProxyError::Upstream("Ollama model catalog service returned invalid JSON".to_string())
        })?;
        if val.get("models").and_then(Value::as_array).is_none() {
            return Err(ProxyError::Upstream(
                "Ollama model catalog service returned invalid models".to_string(),
            ));
        }
        return Ok(Json(val));
    }

    // Fixture catalog is available only when mock mode is explicitly enabled.
    Ok(Json(json!({
        "nexus_execution_mode": "mock",
        "models": [
            {
                "name": "llama3.2:latest",
                "model": "llama3.2:latest",
                "modified_at": "2026-11-18T00:00:00.000000000Z",
                "size": 2048000000u64,
                "digest": "sha256:a1b2c3d4e5f60000000000000000000000000000000000000000000000000000",
                "details": {
                    "parent_model": "",
                    "format": "gguf",
                    "family": "llama",
                    "families": ["llama"],
                    "parameter_size": "3.2B",
                    "quantization_level": "Q4_K_M"
                }
            },
            {
                "name": "nomic-embed-text:latest",
                "model": "nomic-embed-text:latest",
                "modified_at": "2026-11-18T00:00:00.000000000Z",
                "size": 274000000u64,
                "digest": "sha256:b2c3d4e5f6a10000000000000000000000000000000000000000000000000000",
                "details": {
                    "parent_model": "",
                    "format": "gguf",
                    "family": "nomic",
                    "families": ["nomic"],
                    "parameter_size": "137M",
                    "quantization_level": "F16"
                }
            }
        ]
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FailureMemory, ProxyConfig, ToolCache, Verifier};
    use axum::{http::StatusCode, routing::get, Router};
    use nexus_airlock::Airlock;
    use nexus_store::NexusStore;
    use std::sync::Arc;

    fn test_state(mock_ollama: bool, url: String) -> AppState {
        AppState {
            config: ProxyConfig { mock_ollama, ollama_url: url, ..ProxyConfig::default() },
            store: Arc::new(NexusStore::open_in_memory().unwrap()),
            airlock: Arc::new(Airlock::with_threshold(250)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: reqwest::Client::new(),
            mcp_gateway: None,
        }
    }

    async fn invoke(state: AppState) -> (StatusCode, Value) {
        let response = match tags_handler(State(state)).await {
            Ok(response) => response.into_response(),
            Err(error) => error.into_response(),
        };
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 32768).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn live_catalog_passthrough_and_fail_closed() {
        let cases = [
            (StatusCode::OK, r#"{"models":[{"name":"upstream"}]}"#, true),
            (StatusCode::SERVICE_UNAVAILABLE, r#"{"error":"sensitive detail"}"#, false),
            (StatusCode::OK, "not json", false),
            (StatusCode::OK, r#"{"error":"bad response"}"#, false),
            (StatusCode::OK, r#"{"models":{}}"#, false),
        ];
        for (status, body, succeeds) in cases {
            let app = Router::new().route("/api/tags", get(move || async move { (status, body) }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let (code, response) = invoke(test_state(false, url)).await;
            task.abort();
            if succeeds {
                assert_eq!(code, StatusCode::OK);
                assert_eq!(response, serde_json::from_str::<Value>(body).unwrap());
            } else {
                assert_eq!(code, StatusCode::BAD_GATEWAY);
                assert!(response.get("models").is_none());
                assert!(!response.to_string().contains("sensitive detail"));
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let (code, response) = invoke(test_state(false, url)).await;
        assert_eq!(code, StatusCode::BAD_GATEWAY);
        assert!(response.get("models").is_none());
    }

    #[tokio::test]
    async fn mock_catalog_is_labeled() {
        let (code, response) = invoke(test_state(true, "http://127.0.0.1:1".to_string())).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(response["nexus_execution_mode"], "mock");
        assert!(!response["models"].as_array().unwrap().is_empty());
    }
}
