// =============================================================================
// File: crates/nexus-proxy/src/routes/tools.rs
// Purpose: Tool execution route handler with authenticated MCP Gateway bridge.
// Security: Validates trusted ToolCard policy before dispatch, bounds payloads,
//          and never forwards caller-controlled risk/approval or mock fields.
// Security references: CWE-20 (input validation), CWE-306 (authentication).
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::cache::{canonicalize_json_str, compute_canonical_args_hash, now_epoch_ms};
use crate::error::ProxyError;
use crate::executor::{
    execute_tool_pipeline_tuned, ToolExecuteRequest, ToolExecuteResponse, TOOL_OUTPUT_ARCHIVAL_FAILED,
};
use crate::server::AppState;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant};

const MAX_GATEWAY_REQUEST_BYTES: usize = 256 * 1024;
const MAX_GATEWAY_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct GatewayToolResponse {
    result: Value,
}

/// `POST /nexus/tools/execute` handler.
pub async fn tools_execute_handler(
    State(state): State<AppState>,
    Json(raw_body): Json<Value>,
) -> Result<impl IntoResponse, ProxyError> {
    let obj = raw_body
        .as_object()
        .ok_or_else(|| ProxyError::BadRequest("Request body must be a JSON object".to_string()))?;

    let _tool_name = obj
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ProxyError::BadRequest("Missing or empty required field 'tool_name'".to_string())
        })?;

    let req: ToolExecuteRequest = serde_json::from_value(raw_body)
        .map_err(|e| ProxyError::BadRequest(format!("Failed to parse ToolExecuteRequest: {e}")))?;

    if state.mcp_gateway.is_some() {
        if let Ok(Some(card)) = state.store.get_tool_card(&req.tool_name) {
            if req.tool_name.trim() != card.id.as_str() {
                return Err(ProxyError::Validation(
                    "Live MCP tool names must use the exact server:tool registry ID".to_string(),
                ));
            }
            return Ok(Json(execute_gateway_tool(req, card, &state).await?));
        }
        if !is_virtual_tool(&req.tool_name) {
            return Err(ProxyError::NotFound(
                "Tool is not present in the authenticated MCP Gateway registry".to_string(),
            ));
        }
    }

    let tuning = state.current_tuning().await;
    let resp = execute_tool_pipeline_tuned(
        req,
        &state.store,
        &state.airlock,
        &state.cache,
        &state.failure_memory,
        &state.verifier,
        &tuning,
    );

    Ok(Json(resp))
}

pub(crate) async fn execute_gateway_tool(
    req: ToolExecuteRequest,
    card: nexus_store::ToolCard,
    state: &AppState,
) -> Result<ToolExecuteResponse, ProxyError> {
    let tuning = state.current_tuning().await;
    let gateway = state
        .mcp_gateway
        .as_ref()
        .ok_or_else(|| ProxyError::Internal("MCP Gateway is not configured".to_string()))?;
    let tool_name = req.tool_name.trim().to_string();
    let session_id = req
        .session_id
        .clone()
        .unwrap_or_else(|| "default-session".to_string());
    let policy_tool_id = card.id.clone();
    let level = trusted_side_effect_level(&policy_tool_id, &state.store);
    let trusted_grant = trusted_tool_grant(&policy_tool_id, &level);

    state.verifier.verify_tool_call_for_session(
        Some(&session_id),
        &tool_name,
        &req.args,
        &level,
        Some(trusted_grant),
        Some(trusted_grant),
        Some(trusted_grant),
        &state.store,
    )?;

    // Gateway dispatch does not yet implement durable idempotency. Reject the
    // requested guarantee before issuing any potentially side-effecting call.
    if level != "readonly" && req.idempotency_key.is_some() {
        return Err(ProxyError::NotImplemented(
            "Idempotency for side-effecting tool calls is not implemented; no action was executed".to_string(),
        ));
    }

    let args_json = serde_json::to_vec(&req.args)?;
    if args_json.len() > MAX_GATEWAY_REQUEST_BYTES {
        return Err(ProxyError::BadRequest(
            "MCP tool arguments exceed the 256 KiB limit".to_string(),
        ));
    }
    let call_id = req
        .tool_call_id
        .unwrap_or_else(|| format!("mcp_{}", now_epoch_ms()));
    let args_hash = compute_canonical_args_hash(&req.args);
    if tuning.failure_loop_guard
        && state
            .failure_memory
            .is_blocked(&session_id, &tool_name, &args_hash)
    {
        return Ok(ToolExecuteResponse {
            tool_call_id: call_id,
            success: false,
            summary: "Blocked by failure memory: repeated broken call detected".to_string(),
            extracted_facts: vec![],
            error: Some("Blocked by failure memory: repeated broken call detected".to_string()),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
        });
    }

    let now_ms = now_epoch_ms();
    let tuned_max_ttl_ms = tuning.readonly_cache_ttl_ms.min(i64::MAX as u64) as i64;
    let cache_age_ms = req
        .ttl
        .map(|v| v.min(tuned_max_ttl_ms))
        .unwrap_or(tuned_max_ttl_ms);
    let cache_allowed = tuning.semantic_cache_enabled
        && level == "readonly"
        && req.mock_output.is_none()
        && req.simulate_failure != Some(true)
        && cache_age_ms > 0;
    if cache_allowed {
        if let Some(cached) = state.cache.get_readonly(
            &session_id,
            &tool_name,
            &args_hash,
            "gateway-v1",
            now_ms,
            cache_age_ms,
        ) {
            let artifact_available = match &cached.raw_artifact_id {
                Some(id) => state.store.artifact_exists(id, now_ms).unwrap_or(false),
                None => true,
            };
            if artifact_available {
                return Ok(ToolExecuteResponse {
                    tool_call_id: call_id,
                    success: cached.success,
                    summary: cached.summary,
                    extracted_facts: cached.extracted_facts,
                    error: cached.error,
                    raw_artifact_id: cached.raw_artifact_id,
                    next_capabilities: cached.next_capabilities,
                    cache_hit: true,
                    deduplicated: None,
                });
            }
        }
    }

    let url = gateway
        .base_url
        .join("/v1/tools/call")
        .map_err(|_| ProxyError::Internal("Invalid MCP Gateway URL".to_string()))?;
    let response = state
        .http_client
        .post(url)
        .bearer_auth(&gateway.token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&json!({
            "server": card.server_name,
            "tool": card.tool_name,
            "arguments": req.args.clone(),
        }))
        .send()
        .await
        .map_err(|_| ProxyError::Upstream("MCP Gateway request failed or timed out".to_string()))?;
    if !response.status().is_success() {
        let message = format!("MCP Gateway returned HTTP {}", response.status());
        state.failure_memory.record_failure(
            &session_id,
            &tool_name,
            &args_hash,
            &message,
            &state.store,
        );
        return Err(ProxyError::Upstream(
            "MCP Gateway tool execution failed".to_string(),
        ));
    }

    let mut stream = response.bytes_stream();
    let mut payload = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|_| ProxyError::Upstream("MCP Gateway response stream failed".to_string()))?;
        if payload.len() + chunk.len() > MAX_GATEWAY_RESPONSE_BYTES {
            let message = "MCP Gateway response exceeded the 1 MiB limit";
            state.failure_memory.record_failure(
                &session_id,
                &tool_name,
                &args_hash,
                message,
                &state.store,
            );
            return Err(ProxyError::Upstream(message.to_string()));
        }
        payload.extend_from_slice(&chunk);
    }
    let gateway_result: GatewayToolResponse = serde_json::from_slice(&payload).map_err(|_| {
        ProxyError::Upstream("MCP Gateway returned an invalid response".to_string())
    })?;
    if gateway_result
        .result
        .get("isError")
        .and_then(Value::as_bool)
        == Some(true)
    {
        let message = "MCP server reported a tool execution error";
        state.failure_memory.record_failure(
            &session_id,
            &tool_name,
            &args_hash,
            message,
            &state.store,
        );
        return Err(ProxyError::Upstream(message.to_string()));
    }

    let raw_output = if let Some(text) = gateway_result.result.as_str() {
        text.to_string()
    } else {
        gateway_result.result.to_string()
    };
    let ttl = req.ttl;
    let tuned_airlock;
    let effective_airlock: &nexus_airlock::Airlock = if tuning.airlock_threshold == crate::ProxyRuntimeTuning::default().airlock_threshold {
        state.airlock.as_ref()
    } else {
        tuned_airlock = nexus_airlock::Airlock::with_threshold(tuning.airlock_threshold);
        &tuned_airlock
    };
    let airlock_result = effective_airlock.intercept(
        &tool_name,
        &canonicalize_json_str(&req.args.to_string()),
        raw_output.as_bytes(),
        ttl,
        &state.store,
    );
    let (summary, artifact_id) = match airlock_result {
        Ok(nexus_airlock::AirlockOutcome::PassThrough { text, .. }) => (text, None),
        Ok(nexus_airlock::AirlockOutcome::Intercepted {
            artifact_id,
            concept_map,
            ..
        }) => (concept_map, Some(artifact_id)),
        // The MCP operation has already run. Never leak raw output or imply
        // that a failed archive means the side effect did not occur.
        Err(_) => return Err(ProxyError::Internal(TOOL_OUTPUT_ARCHIVAL_FAILED.to_string())),
    };

    if cache_allowed {
        state.cache.put_readonly(
            &session_id,
            &tool_name,
            &args_hash,
            "gateway-v1",
            crate::cache::CachedToolResult {
                tool_call_id: call_id.clone(),
                success: true,
                summary: summary.clone(),
                extracted_facts: vec![],
                error: None,
                raw_artifact_id: artifact_id.clone(),
                next_capabilities: vec![],
                created_at_ms: now_epoch_ms(),
                ttl_ms: Some(cache_age_ms),
            },
        );
    }

    // Live events: ids only, never the output (CWE-200).
    if let Some(id) = artifact_id.as_deref() {
        crate::events::airlock_captured(&session_id, "tool", id);
    }
    crate::events::tool_executed(&session_id, &tool_name, false, artifact_id.as_deref());

    Ok(ToolExecuteResponse {
        tool_call_id: call_id,
        success: true,
        summary,
        extracted_facts: vec![],
        error: None,
        raw_artifact_id: artifact_id,
        next_capabilities: vec![],
        cache_hit: false,
        deduplicated: None,
    })
}

pub(crate) fn is_virtual_tool(name: &str) -> bool {
    matches!(
        name.trim().strip_prefix("virtual:").unwrap_or(name.trim()),
        "capability.find" | "artifact.query" | "memory.recall" | "task.update"
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct ToolsRouteQuery {
    pub q: Option<String>,
    pub top_k: Option<usize>,
}

/// `GET /nexus/tools` handler listing all registered ToolCards cleanly.
pub async fn tools_list_handler(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ProxyError> {
    let tools = state.store.list_tool_cards()?;
    Ok(Json(json!({
        "count": tools.len(),
        "tools": tools,
    })))
}

/// `GET /nexus/tools/route` handler running hybrid BM25 + semantic ToolCard routing.
pub async fn tools_route_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<ToolsRouteQuery>,
) -> Result<impl IntoResponse, ProxyError> {
    let q = params.q.unwrap_or_default();
    let trimmed = q.trim();
    if trimmed.len() > 1024 {
        return Err(ProxyError::BadRequest(
            "Routing query exceeds 1024 characters".to_string(),
        ));
    }
    let top_k = params.top_k.unwrap_or(5).clamp(1, 25);
    if trimmed.is_empty() {
        let mut tools = state.store.list_tool_cards()?;
        tools.truncate(top_k);
        let results: Vec<Value> = tools
            .into_iter()
            .map(|card| {
                json!({
                    "card": card,
                    "score": 1.0,
                    "bm25_score": 0.0,
                    "vector_score": 0.0,
                    "low_confidence": false,
                })
            })
            .collect();
        return Ok(Json(json!({
            "query": trimmed,
            "top_k": top_k,
            "results": results,
        })));
    }
    let q_emb = nexus_store::compute_deterministic_embedding(trimmed, 64);
    let results = state.store.route_tools(trimmed, Some(&q_emb), top_k)?;
    Ok(Json(json!({
        "query": trimmed,
        "top_k": top_k,
        "results": results,
    })))
}
