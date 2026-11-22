// =============================================================================
// File: crates/nexus-proxy/src/routes/state.rs
// Purpose: State summary endpoint for nexus-proxy (Track 1 - Feature F-04).
// Security Controls:
//   - NIST SP 800-53 AU-10 (Audit Non-Repudiation)
//   - CWE-89 (SQL Injection Prevention via Parameterized rusqlite bindings)
// =============================================================================

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::cache::now_epoch_ms;
use crate::error::ProxyError;
use crate::server::AppState;

#[derive(Debug, Default, Deserialize)]
pub struct GraphQuery {
    pub session_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PruneRequest {
    pub now_ms: Option<i64>,
}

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

/// `GET /nexus/graph` handler returning Task State Graph nodes & edges for a session.
pub async fn state_graph_handler(
    State(state): State<AppState>,
    Query(query): Query<GraphQuery>,
) -> Result<impl IntoResponse, ProxyError> {
    let session_id = query
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default-session");
    if session_id.len() > 256 {
        return Err(ProxyError::BadRequest(
            "session_id must not exceed 256 characters".to_string(),
        ));
    }
    let (nodes, edges) = state.store.get_session_task_graph(session_id)?;
    Ok(Json(json!({
        "session_id": session_id,
        "nodes": nodes,
        "edges": edges,
    })))
}

/// `GET /nexus/state/details` handler returning SQLite stats, WAL mode, sessions, and recent artifact metadata.
pub async fn state_details_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    let summary = state.store.state_summary()?;
    let database = state.store.database_stats()?;
    let sessions = state.store.list_sessions()?;
    let recent_artifacts = state.store.list_artifacts_metadata(25)?;
    Ok(Json(json!({
        "summary": {
            "artifacts": summary.artifacts_count,
            "episodic_memories": summary.episodic_memories_count,
            "task_nodes": summary.task_nodes_count,
            "task_edges": summary.task_edges_count,
            "tool_cards": summary.tool_cards_count,
        },
        "database": database,
        "sessions": sessions,
        "recent_artifacts": recent_artifacts,
    })))
}

/// `POST /nexus/state/prune` handler pruning expired Airlock artifacts atomically and running a passive WAL checkpoint.
pub async fn state_prune_handler(
    State(state): State<AppState>,
    body: Option<Json<PruneRequest>>,
) -> Result<impl IntoResponse, ProxyError> {
    let now_ms = body
        .and_then(|Json(req)| req.now_ms)
        .filter(|ts| *ts > 0)
        .unwrap_or_else(now_epoch_ms);
    let pruned_artifacts = state.store.prune_expired_artifacts(now_ms)?;
    let database = state.store.database_stats()?;
    let summary = state.store.state_summary()?;
    Ok(Json(json!({
        "pruned_artifacts": pruned_artifacts,
        "now_ms": now_ms,
        "database": database,
        "summary": {
            "artifacts": summary.artifacts_count,
            "episodic_memories": summary.episodic_memories_count,
            "task_nodes": summary.task_nodes_count,
            "task_edges": summary.task_edges_count,
            "tool_cards": summary.tool_cards_count,
        },
    })))
}
