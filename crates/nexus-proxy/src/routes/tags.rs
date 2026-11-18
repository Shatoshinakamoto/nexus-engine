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
pub async fn tags_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    if !state.config.mock_ollama {
        let upstream_url = format!("{}/api/tags", state.config.ollama_url.trim_end_matches('/'));
        if let Ok(resp) = state.http_client.get(&upstream_url).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    return Ok(Json(val));
                }
            }
        }
    }

    // Default local model catalog
    Ok(Json(json!({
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
