// =============================================================================
// File: crates/nexus-proxy/src/routes/tools.rs
// Purpose: Tool execution route handler (Track 1 - Features F-04, F-13, F-14).
// Security Controls:
//   - CWE-20 (Improper Input Validation)
//   - OWASP ASVS L2 V5.1 (Fail-Closed Execution)
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::Value;

use crate::error::ProxyError;
use crate::executor::{execute_tool_pipeline, ToolExecuteRequest};
use crate::server::AppState;

/// `POST /nexus/tools/execute` handler.
pub async fn tools_execute_handler(
    State(state): State<AppState>,
    Json(raw_body): Json<Value>,
) -> Result<impl IntoResponse, ProxyError> {
    let obj = raw_body.as_object().ok_or_else(|| {
        ProxyError::BadRequest("Request body must be a JSON object".to_string())
    })?;

    let _tool_name = obj
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProxyError::BadRequest("Missing or empty required field 'tool_name'".to_string()))?;

    let req: ToolExecuteRequest = serde_json::from_value(raw_body)
        .map_err(|e| ProxyError::BadRequest(format!("Failed to parse ToolExecuteRequest: {e}")))?;

    let resp = execute_tool_pipeline(
        req,
        &state.store,
        &state.airlock,
        &state.cache,
        &state.failure_memory,
        &state.verifier,
    );

    Ok(Json(resp))
}
