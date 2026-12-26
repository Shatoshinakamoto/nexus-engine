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
        return Err(ProxyError::BadRequest(
            "Memory content must not be empty".to_string(),
        ));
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

#[derive(Debug, Default, Deserialize)]
pub struct UpdateProxyConfigRequest {
    pub token_budget: Option<usize>,
    pub airlock_threshold: Option<usize>,
    pub top_k_tools: Option<usize>,
    pub working_memory_max_words: Option<usize>,
    pub episodic_recall_budget_tokens: Option<usize>,
    pub system_instructions_override: Option<String>,
    pub semantic_cache_enabled: Option<bool>,
    pub semantic_cache_threshold: Option<f32>,
    pub readonly_cache_ttl_ms: Option<u64>,
    pub failure_loop_guard: Option<bool>,
    pub strict_schema_validation: Option<bool>,
    pub require_fact_provenance: Option<bool>,
    pub vision_dedup_enabled: Option<bool>,
    pub active_model_mode: Option<String>,
    pub quality_tier: Option<String>,
}

/// `GET /nexus/config` handler returning full startup + live-tunable middleware & proxy config.
pub async fn config_get_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    let tuning = state.current_tuning().await;
    Ok(Json(json!({
        "ok": true,
        "startup": {
            "host": state.config.host,
            "port": state.config.port,
            "ollama_url": state.config.ollama_url,
            "db_path": state.config.db_path,
            "mock_ollama": state.config.mock_ollama,
            "mcp_gateway_enabled": state.mcp_gateway.is_some(),
        },
        "tuning": tuning,
    })))
}

/// Settings key under which the live tuning is kept in the state database (backend idea 57).
pub const TUNING_SETTING_KEY: &str = "proxy.tuning";

/// Validates `req` and applies it to `guard`. All or nothing: on the first invalid field nothing is changed (the
/// update is made on a copy that replaces `guard` only when every field passed).
///
/// # Security
/// Range and allow-list checks for every field (CWE-20, CWE-400). Used for requests and for the stored copy read
/// back at start, so a hand-edited database cannot bring in an out-of-range value either.
pub fn apply_tuning_update(
    target: &mut crate::ProxyRuntimeTuning,
    req: UpdateProxyConfigRequest,
) -> Result<(), ProxyError> {
    let mut guard = target.clone();
    if let Some(tb) = req.token_budget {
        if !(64..=32_768).contains(&tb) {
            return Err(ProxyError::BadRequest(
                "token_budget must be between 64 and 32768".to_string(),
            ));
        }
        guard.token_budget = tb;
    }
    if let Some(at) = req.airlock_threshold {
        if !(50..=8_192).contains(&at) {
            return Err(ProxyError::BadRequest(
                "airlock_threshold must be between 50 and 8192".to_string(),
            ));
        }
        guard.airlock_threshold = at;
    }
    if let Some(topk) = req.top_k_tools {
        if !(1..=50).contains(&topk) {
            return Err(ProxyError::BadRequest(
                "top_k_tools must be between 1 and 50".to_string(),
            ));
        }
        guard.top_k_tools = topk;
    }
    if let Some(wm) = req.working_memory_max_words {
        if !(100..=4_096).contains(&wm) {
            return Err(ProxyError::BadRequest(
                "working_memory_max_words must be between 100 and 4096".to_string(),
            ));
        }
        guard.working_memory_max_words = wm;
    }
    if let Some(ep) = req.episodic_recall_budget_tokens {
        if !(32..=8_192).contains(&ep) {
            return Err(ProxyError::BadRequest(
                "episodic_recall_budget_tokens must be between 32 and 8192".to_string(),
            ));
        }
        guard.episodic_recall_budget_tokens = ep;
    }
    if let Some(sys) = req.system_instructions_override {
        let trimmed = sys.trim().to_string();
        if trimmed.len() > 16_384 {
            return Err(ProxyError::BadRequest(
                "system_instructions_override must be <= 16384 characters".to_string(),
            ));
        }
        guard.system_instructions_override = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
    }
    if let Some(sc) = req.semantic_cache_enabled {
        guard.semantic_cache_enabled = sc;
    }
    if let Some(sct) = req.semantic_cache_threshold {
        if !sct.is_finite() || !(0.50..=1.0).contains(&sct) {
            return Err(ProxyError::BadRequest(
                "semantic_cache_threshold must be between 0.50 and 1.00".to_string(),
            ));
        }
        guard.semantic_cache_threshold = sct;
    }
    if let Some(ttl) = req.readonly_cache_ttl_ms {
        // The same limit as in cache.rs, so every accepted value has its full effect.
        if ttl > crate::cache::MAX_CACHE_TTL_MS as u64 {
            return Err(ProxyError::BadRequest(
                "readonly_cache_ttl_ms must be <= 86400000 ms".to_string(),
            ));
        }
        guard.readonly_cache_ttl_ms = ttl;
    }
    if let Some(flg) = req.failure_loop_guard {
        guard.failure_loop_guard = flg;
    }
    if let Some(ssv) = req.strict_schema_validation {
        guard.strict_schema_validation = ssv;
    }
    if let Some(rfp) = req.require_fact_provenance {
        guard.require_fact_provenance = rfp;
    }
    if let Some(vde) = req.vision_dedup_enabled {
        guard.vision_dedup_enabled = vde;
    }
    if let Some(mode) = req.active_model_mode {
        if !matches!(
            mode.as_str(),
            "standard_proxy" | "native_nexus" | "mamba_hybrid" | "fourth_mode"
        ) {
            return Err(ProxyError::BadRequest(
                "active_model_mode must be standard_proxy, native_nexus, mamba_hybrid, or fourth_mode".to_string(),
            ));
        }
        guard.active_model_mode = mode;
    }
    if let Some(tier) = req.quality_tier {
        if !matches!(
            tier.as_str(),
            "low" | "medium" | "high" | "ultra" | "custom"
        ) {
            return Err(ProxyError::BadRequest(
                "quality_tier must be low, medium, high, ultra, or custom".to_string(),
            ));
        }
        guard.quality_tier = tier;
    }

    *target = guard;
    Ok(())
}

/// Every field of `t` as an update request, to re-validate a stored copy with [`apply_tuning_update`].
pub fn tuning_as_update(t: &crate::ProxyRuntimeTuning) -> UpdateProxyConfigRequest {
    UpdateProxyConfigRequest {
        token_budget: Some(t.token_budget),
        airlock_threshold: Some(t.airlock_threshold),
        top_k_tools: Some(t.top_k_tools),
        working_memory_max_words: Some(t.working_memory_max_words),
        episodic_recall_budget_tokens: Some(t.episodic_recall_budget_tokens),
        system_instructions_override: Some(
            t.system_instructions_override.clone().unwrap_or_default(),
        ),
        semantic_cache_enabled: Some(t.semantic_cache_enabled),
        semantic_cache_threshold: Some(t.semantic_cache_threshold),
        readonly_cache_ttl_ms: Some(t.readonly_cache_ttl_ms),
        failure_loop_guard: Some(t.failure_loop_guard),
        strict_schema_validation: Some(t.strict_schema_validation),
        require_fact_provenance: Some(t.require_fact_provenance),
        vision_dedup_enabled: Some(t.vision_dedup_enabled),
        active_model_mode: Some(t.active_model_mode.clone()),
        quality_tier: Some(t.quality_tier.clone()),
    }
}

/// The tuning to start with: the stored copy when it reads back and passes every check, else `startup`.
/// A stored copy that fails is ignored (and logged without its content), so the proxy falls back to its safe
/// startup values instead of refusing to start (fail safe; the guards are on by default).
pub fn load_stored_tuning(
    store: &nexus_store::NexusStore,
    startup: &crate::ProxyRuntimeTuning,
) -> crate::ProxyRuntimeTuning {
    let Ok(Some(text)) = store.get_setting(TUNING_SETTING_KEY) else {
        return startup.clone();
    };
    let mut out = startup.clone();
    match serde_json::from_str::<crate::ProxyRuntimeTuning>(&text)
        .map_err(|_| ProxyError::BadRequest("unreadable".into()))
        .and_then(|stored| apply_tuning_update(&mut out, tuning_as_update(&stored)))
    {
        Ok(()) => out,
        Err(_) => {
            // SECURITY: no stored text in the log (it may hold system instructions; CWE-532).
            eprintln!("nexus-proxy: the stored tuning was not valid and was ignored; using the startup values");
            startup.clone()
        }
    }
}

/// Writes the tuning to the state database so it survives a restart (backend idea 57).
fn save_tuning(state: &AppState, t: &crate::ProxyRuntimeTuning) -> Result<(), ProxyError> {
    let text = serde_json::to_string(t).map_err(|e| ProxyError::Internal(e.to_string()))?;
    state
        .store
        .put_setting(TUNING_SETTING_KEY, &text, now_epoch_ms())
        // SECURITY: a fixed message; database details stay out of the answer (CWE-209).
        .map_err(|_| ProxyError::Internal("the tuning could not be saved".into()))
}

/// `POST /nexus/config` handler validating and applying live middleware parameters (`CWE-20`, `CWE-400`).
/// Since 2026-11-24 the change is all or nothing, and the result is stored in the state database so it survives a
/// restart (backend idea 57).
pub async fn config_post_handler(
    State(state): State<AppState>,
    Json(req): Json<UpdateProxyConfigRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let mut guard = state.runtime_tuning.write().await;
    let mut next = guard.clone();
    apply_tuning_update(&mut next, req)?;
    save_tuning(&state, &next)?;
    *guard = next.clone();
    drop(guard);

    Ok(Json(json!({
        "ok": true,
        "tuning": next,
        "persisted": true,
    })))
}

/// `POST /nexus/config/reset` handler restoring live tuning back to startup `ProxyConfig`.
pub async fn config_reset_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    let reset = crate::ProxyRuntimeTuning::from_proxy_config(&state.config);
    // The stored copy goes too, so the next start uses the startup values (backend idea 57).
    state
        .store
        .delete_setting(TUNING_SETTING_KEY)
        .map_err(|_| ProxyError::Internal("the stored tuning could not be removed".into()))?;
    let mut guard = state.runtime_tuning.write().await;
    *guard = reset.clone();
    drop(guard);

    Ok(Json(json!({
        "ok": true,
        "reset": true,
        "tuning": reset,
    })))
}
