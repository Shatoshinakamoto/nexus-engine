// =============================================================================
// File: crates/nexus-proxy/src/routes/state.rs
// Purpose: State summary endpoint for nexus-proxy (Track 1 - Feature F-04).
// Security Controls:
//   - NIST SP 800-53 AU-10 (Audit Non-Repudiation)
//   - CWE-89 (SQL Injection Prevention via Parameterized rusqlite bindings)
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::error::ProxyError;
use crate::server::AppState;

/// `GET /nexus/state/summary` handler.
pub async fn state_summary_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    let summary = state.store.state_summary()?;
    Ok(Json(json!({
        "artifacts": summary.artifacts_count,
        "episodic_memories": summary.episodic_memories_count,
        "task_nodes": summary.task_nodes_count,
        "task_edges": summary.task_edges_count,
        "tool_cards": summary.tool_cards_count,
    })))
}
