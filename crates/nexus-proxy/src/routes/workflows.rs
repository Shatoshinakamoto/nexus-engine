// =============================================================================
// File: crates/nexus-proxy/src/routes/workflows.rs
// Purpose: Declarative workflow execution route handler (Track 1 - Feature F-15).
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
//   - OWASP ASVS L2 V5.1 (Fail-Closed Execution)
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;

use crate::error::ProxyError;
use crate::server::AppState;
use crate::workflows::{execute_workflow_pipeline, WorkflowRequest};

/// `POST /nexus/workflows/execute` handler.
pub async fn workflows_execute_handler(
    State(state): State<AppState>,
    Json(req): Json<WorkflowRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let resp = execute_workflow_pipeline(
        req,
        &state.store,
        &state.airlock,
        &state.cache,
        &state.failure_memory,
        &state.verifier,
    );
    Ok(Json(resp))
}
