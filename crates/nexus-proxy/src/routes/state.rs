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
    let actual_now = now_epoch_ms();
    let max_allowed = actual_now.saturating_add(60_000);
    let now_ms = match body.and_then(|Json(req)| req.now_ms) {
        Some(ts) => {
            if ts <= 0 || ts > max_allowed {
                return Err(ProxyError::BadRequest(
                    "Invalid prune now_ms: must be positive and not exceed current server time + 60s".to_string(),
                ));
            }
            ts
        }
        None => actual_now,
    };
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

#[derive(Debug, Default, Deserialize)]
pub struct MemoryQuery {
    pub session_id: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertMemoryRequest {
    pub id: Option<String>,
    pub session_id: Option<String>,
    pub entry_type: Option<String>,
    pub content: String,
    pub source_artifact_id: Option<String>,
    pub confidence: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteMemoryRequest {
    pub id: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FailuresClearRequest {
    pub session_id: Option<String>,
}

/// `GET /nexus/memories` handler listing episodic memories (newest first).
pub async fn memories_list_handler(
    State(state): State<AppState>,
    Query(query): Query<MemoryQuery>,
) -> Result<impl IntoResponse, ProxyError> {
    let sid = query
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let memories = state.store.list_memories(sid, limit)?;
    Ok(Json(json!({
        "count": memories.len(),
        "memories": memories,
    })))
}

/// `POST /nexus/memories` handler inserting or updating an episodic memory entry.
pub async fn memories_upsert_handler(
    State(state): State<AppState>,
    Json(req): Json<UpsertMemoryRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let session_id = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default-session")
        .to_string();
    let content = req.content.trim().to_string();
    if content.is_empty() {
        return Err(ProxyError::BadRequest("Memory content must not be empty".to_string()));
    }
    let now_ms = now_epoch_ms();
    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("mem_{now_ms}"));
    let entry_type = req
        .entry_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("fact")
        .to_string();
    let confidence = req.confidence.unwrap_or(0.9);
    let mem = nexus_store::EpisodicMemory {
        id: id.clone(),
        session_id: session_id.clone(),
        entry_type,
        content,
        source_artifact_id: req.source_artifact_id,
        confidence,
        embedding: None,
        created_at: now_ms,
    };
    state
        .store
        .insert_memory(&mem)
        .map_err(|e| ProxyError::Validation(e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "id": id,
        "session_id": session_id,
    })))
}

/// `POST /nexus/memories/delete` handler deleting an episodic memory by ID (and optional session scope).
pub async fn memories_delete_handler(
    State(state): State<AppState>,
    Json(req): Json<DeleteMemoryRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let id = req.id.trim();
    if id.is_empty() {
        return Err(ProxyError::BadRequest("Missing memory 'id'".to_string()));
    }
    let sid = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let deleted = state.store.delete_memory(id, sid)?;
    Ok(Json(json!({
        "deleted": deleted,
        "id": id,
    })))
}

/// `GET /nexus/failures` handler returning Failure Memory records.
pub async fn failures_list_handler(
    State(state): State<AppState>,
    Query(query): Query<MemoryQuery>,
) -> Result<impl IntoResponse, ProxyError> {
    let sid = query
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let records = state.failure_memory.list_failures(sid);
    let entries: Vec<_> = records
        .into_iter()
        .map(|r| {
            json!({
                "session_id": r.session_id,
                "tool_name": r.tool_name,
                "args_hash": r.args_hash,
                "failure_count": r.failure_count,
                "last_error": r.last_error,
                "failed_at_ms": r.failed_at_ms,
            })
        })
        .collect();
    Ok(Json(json!({
        "count": entries.len(),
        "failures": entries,
    })))
}

/// `POST /nexus/failures/clear` handler resetting Failure Memory blocks (all or session-scoped).
pub async fn failures_clear_handler(
    State(state): State<AppState>,
    body: Option<Json<FailuresClearRequest>>,
) -> Result<impl IntoResponse, ProxyError> {
    let sid = body
        .as_ref()
        .and_then(|Json(r)| r.session_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cleared = state.failure_memory.clear_failures(sid);
    Ok(Json(json!({
        "cleared": cleared,
    })))
}
