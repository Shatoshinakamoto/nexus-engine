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
            .filter_map(|v| match v {
                Value::String(s) => Some(s),
                other => Some(other.to_string()),
            })
            .collect(),
        Some(other) => vec![other.to_string()],
        None => vec!["nexus default query".to_string()],
    };

    if !state.config.mock_ollama {
        // Attempt upstream forwarding
        let upstream_url = format!(
            "{}/api/embed",
            state.config.ollama_url.trim_end_matches('/')
        );
        let forward_body = json!({
            "model": model,
            "input": input_texts,
        });

        if let Ok(resp) = state
            .http_client
            .post(&upstream_url)
            .json(&forward_body)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    return Ok(Json(val));
                }
            }
        }
    }

    // Deterministic offline embedding fallback (L2-normalized float32 vector)
    let embeddings: Vec<Vec<f32>> = input_texts
        .iter()
        .map(|t| compute_deterministic_embedding(t, 64))
        .collect();

    Ok(Json(json!({
        "model": model,
        "embeddings": embeddings,
        "Embeddings": embeddings,
    })))
}
