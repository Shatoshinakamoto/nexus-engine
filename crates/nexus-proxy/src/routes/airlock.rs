// =============================================================================
// File: crates/nexus-proxy/src/routes/airlock.rs
// Purpose: Direct Data Airlock ingestion endpoint (Track 1 - Feature F-05).
// Security Controls:
//   - CWE-400: Lossless offloading of heavy payloads > 250 tokens to SQLite.
//   - FIPS 180-4: SHA-256 deterministic artifact hashing.
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use nexus_airlock::AirlockOutcome;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cache::canonicalize_json_str;
use crate::error::ProxyError;
use crate::server::AppState;

/// Request payload for `POST /nexus/airlock/ingest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirlockIngestRequest {
    pub tool_name: String,
    pub payload: String,
    pub args: Option<Value>,
    pub args_json: Option<String>,
    pub ttl: Option<i64>,
}

/// `POST /nexus/airlock/ingest` handler.
pub async fn airlock_ingest_handler(
    State(state): State<AppState>,
    Json(req): Json<AirlockIngestRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    if req.tool_name.trim().is_empty() {
        return Err(ProxyError::BadRequest("Missing tool_name".to_string()));
    }

    let args_str = if let Some(ref json_str) = req.args_json {
        json_str.clone()
    } else if let Some(ref args_val) = req.args {
        canonicalize_json_str(&args_val.to_string())
    } else {
        "{}".to_string()
    };

    let outcome = state
        .airlock
        .intercept(
            &req.tool_name,
            &args_str,
            req.payload.as_bytes(),
            req.ttl,
            &state.store,
        )
        .map_err(|_| ProxyError::Internal("Airlock archival failed".to_string()))?;

    let resp = match outcome {
        AirlockOutcome::PassThrough { text, token_count } => json!({
            "outcome": "PassThrough",
            "intercepted": false,
            "artifact_id": Value::Null,
            "text": text,
            "payload": text,
            "summary": text,
            "token_count": token_count,
        }),
        AirlockOutcome::Intercepted {
            artifact_id,
            concept_map,
            structure_map,
            byte_size,
            original_tokens,
            compressed_tokens,
        } => json!({
            "outcome": "Intercepted",
            "intercepted": true,
            "artifact_id": artifact_id,
            "concept_map": concept_map,
            "summary": concept_map,
            "structure_map": structure_map,
            "byte_size": byte_size,
            "original_tokens": original_tokens,
            "compressed_tokens": compressed_tokens,
        }),
    };

    Ok(Json(resp))
}
