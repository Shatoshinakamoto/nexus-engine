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
    execute_tool_pipeline_tuned, ToolExecuteRequest, ToolExecuteResponse, APPROVAL_REQUIRED,
    TOOL_OUTPUT_ARCHIVAL_FAILED,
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
    headers: axum::http::HeaderMap,
    Json(mut raw_body): Json<Value>,
) -> Result<axum::response::Response, ProxyError> {
    // HX-17 (opt-in, NEXUS_MCP_NX_EXEC=1): the management gate (Origin + token) applies to the execute path, and
    // the id of an approved call travels in `mcp_nx_approval`, never inside the typed request (so it cannot be
    // mistaken for a caller-controlled risk field).
    let exec_gate_on = crate::mcp_nx::exec_gate::enabled();
    if exec_gate_on {
        if let Some(refusal) = crate::routes::mcp_nx::guard(&headers) {
            return Ok(refusal);
        }
    }
    let approval_card = raw_body
        .as_object_mut()
        .and_then(|o| o.remove("mcp_nx_approval"));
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

    let mut req: ToolExecuteRequest = serde_json::from_value(raw_body)
        .map_err(|e| ProxyError::BadRequest(format!("Failed to parse ToolExecuteRequest: {e}")))?;

    // NTI-110: browser_agent:run starts nothing and takes no approve arguments; the person starts a run in NEXUS
    // Desktop.
    if req.tool_name.trim() == crate::routes::mcp_nx::BROWSER_AGENT_TOOL {
        if !crate::routes::mcp_nx::browser_agent_enabled() {
            return Ok((
                axum::http::StatusCode::NOT_FOUND,
                Json(json!({"error": "browser agent tool is off; start with NEXUS_BROWSER_AGENT=1", "code": "browser_agent_off"})),
            )
                .into_response());
        }
        let (task, start_url) =
            match crate::routes::mcp_nx::validate_browser_agent_request(&req.args) {
                Ok(pair) => pair,
                Err((code, msg)) => {
                    return Ok((
                        axum::http::StatusCode::BAD_REQUEST,
                        Json(json!({"error": msg, "code": code})),
                    )
                        .into_response());
                }
            };
        return Ok(crate::routes::mcp_nx::browser_agent_not_started(
            &task, &start_url,
        ));
    }

    if exec_gate_on {
        // SECURITY: the level is the TRUSTED one (registry/policy), never the request's; the caller's own
        // approved/allow_* flags are discarded and set only from the server's decision (CWE-863).
        let level = trusted_side_effect_level(&req.tool_name, &state.store);
        let session_id = req
            .session_id
            .clone()
            .unwrap_or_else(|| "default-session".to_string());
        req.approved = None;
        req.allow_write = None;
        req.allow_destructive = None;
        match crate::mcp_nx::exec_gate::decide(
            &session_id,
            req.tool_name.trim(),
            &level,
            &req.args,
            approval_card.as_ref(),
            now_epoch_ms().max(0) as u64,
        ) {
            crate::mcp_nx::exec_gate::ExecDecision::Proceed => {
                if level != "readonly" {
                    req.approved = Some(true);
                    req.allow_write = Some(true);
                    req.allow_destructive = Some(level == "destructive");
                }
            }
            crate::mcp_nx::exec_gate::ExecDecision::NeedsApproval { id } => {
                // SECURITY: the caller gets the id and a text, never the signed card, so it cannot approve its own
                // call (NIST AC-5). `success: false` keeps a client from showing the call as done (CWE-451).
                let call_id = req
                    .tool_call_id
                    .unwrap_or_else(|| format!("call_{}", now_epoch_ms()));
                let held = crate::mcp_nx::exec_gate::held_response(call_id, &id);
                let mut answer = serde_json::to_value(held)?;
                answer["status"] = json!(APPROVAL_REQUIRED);
                answer["side_effect_level"] = json!(level);
                answer["how"] = json!("a person approves the call with the approver token (POST /v1/nexus/mcp/approvals/decide); then send the same call again with the id in `mcp_nx_approval`");
                return Ok((axum::http::StatusCode::ACCEPTED, Json(answer)).into_response());
            }
            crate::mcp_nx::exec_gate::ExecDecision::Deny { message, .. } => {
                return Err(ProxyError::PermissionDenied(message))
            }
        }
    }

    // ARX-6: opt-in guardrail gate (NEXUS_GUARDRAIL=1). Enforces per-session usage budgets
    // and records a hash-chained audit entry for every tool call, BEFORE dispatch. It does
    // not replace the registry allow-list, trusted side-effect level or approval-id flow
    // below (those stay authoritative); it only adds budgets + audit. SECURITY: the level
    // is the TRUSTED one from the registry, never the request's self-declared field.
    if crate::mcp_nx::tool_gate::enabled() || exec_gate_on {
        let level = trusted_side_effect_level(&req.tool_name, &state.store);
        let est = crate::mcp_nx::estimate_tokens(&req.args.to_string());
        let session_id = req
            .session_id
            .clone()
            .unwrap_or_else(|| "default-session".to_string());
        if let crate::mcp_nx::tool_gate::GateDecision::Deny { message, .. } =
            crate::mcp_nx::tool_gate::gate(
                &session_id,
                &req.tool_name,
                &level,
                est,
                now_epoch_ms().max(0) as u64,
            )
        {
            // Denied by policy -> 403 (deny by default, NIST AC-3). No tool was executed.
            return Err(ProxyError::PermissionDenied(message));
        }
    }

    if state.mcp_gateway.is_some() {
        if let Ok(Some(card)) = state.store.get_tool_card(&req.tool_name) {
            if req.tool_name.trim() != card.id.as_str() {
                return Err(ProxyError::Validation(
                    "Live MCP tool names must use the exact server:tool registry ID".to_string(),
                ));
            }
            return Ok(Json(execute_gateway_tool(req, card, &state).await?).into_response());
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

    Ok(Json(resp).into_response())
}

/// Answer for a call that the MCP gateway did not run because it is busy or not ready (HTTP 503). Fixed text: nothing
/// of the gateway's own answer is passed on (CWE-209).
const GATEWAY_BUSY: &str = "The MCP Gateway did not run the call: too many approvals or calls are waiting, or the server is not connected. Send the call again later";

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
            "Idempotency for side-effecting tool calls is not implemented; no action was executed"
                .to_string(),
        ));
    }

    let args_json = serde_json::to_vec(&req.args)?;
    if args_json.len() > MAX_GATEWAY_REQUEST_BYTES {
        return Err(ProxyError::BadRequest(
            "MCP tool arguments exceed the 256 KiB limit".to_string(),
        ));
    }
    // SECURITY: an approval id is accepted only in its exact format (32 lowercase hex characters, CWE-20),
    // checked before the cache or the gateway is touched.
    if req
        .approval_id
        .as_deref()
        .is_some_and(|id| !is_approval_id(id))
    {
        return Err(ProxyError::BadRequest(
            "approval_id must be 32 lowercase hex characters".to_string(),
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
            approval_id: None,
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
        // An approved call must reach the gateway, which spends the approval; never answer it from the cache.
        && req.approval_id.is_none()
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
                    approval_id: None,
                });
            }
        }
    }

    // A call that may change something makes stored answers out of date, in every session, from now until it ends.
    let _change = (level != "readonly").then(|| state.cache.begin_change());
    let seen_changes = state.cache.changes();

    // The approval id (format checked above) goes with the call, so the gateway can match it.
    let mut gateway_body = json!({
        "server": card.server_name,
        "tool": card.tool_name,
        "arguments": req.args.clone(),
    });
    if let Some(id) = req.approval_id.as_deref() {
        gateway_body["approval_id"] = json!(id);
    }

    let url = gateway
        .base_url
        .join("/v1/tools/call")
        .map_err(|_| ProxyError::Internal("Invalid MCP Gateway URL".to_string()))?;
    state.gate_upstream(url.as_str()).await?;
    let response = state
        .http_client
        .post(url)
        .bearer_auth(&gateway.token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&gateway_body)
        .send()
        .await
        .map_err(|_| ProxyError::Upstream("MCP Gateway request failed or timed out".to_string()))?;
    // Backend idea 11: the gateway held the call for the owner's approval. Nothing ran, so this is not a failure
    // for failure memory; the caller sends the same call again with `approval_id` once the owner approved it.
    if response.status() == reqwest::StatusCode::ACCEPTED {
        let held: Value = response.json().await.unwrap_or(Value::Null);
        let id = held
            .pointer("/approval/id")
            .and_then(Value::as_str)
            .filter(|v| is_approval_id(v))
            .ok_or_else(|| {
                ProxyError::Upstream("MCP Gateway returned an invalid approval".to_string())
            })?
            .to_string();
        crate::events::approval_requested(&session_id, &tool_name, &id);
        return Ok(ToolExecuteResponse {
            tool_call_id: call_id,
            success: false,
            summary: format!(
                "Waiting for the owner's approval in NEXUS Desktop (approval {id}). Send the same call again with \"approval_id\": \"{id}\" once it is approved."
            ),
            extracted_facts: vec![],
            error: Some(APPROVAL_REQUIRED.to_string()),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
            approval_id: Some(id),
        });
    }
    if response.status() == reqwest::StatusCode::FORBIDDEN {
        // Not approved, declined, expired, used or changed: nothing ran (fixed text, CWE-209).
        return Err(ProxyError::PermissionDenied(
            "The MCP Gateway refused the call: it is not approved, or the approval does not match it".to_string(),
        ));
    }
    // 503: the gateway did not run the call. Its list of waiting approvals is full, too many calls run at once, its
    // tool list is not ready, or the server is not connected. That says nothing about the call itself, so failure
    // memory must not learn it: the same call would be refused for the rest of the session.
    if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Err(ProxyError::Upstream(GATEWAY_BUSY.to_string()));
    }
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
    let effective_airlock: &nexus_airlock::Airlock =
        if tuning.airlock_threshold == crate::ProxyRuntimeTuning::default().airlock_threshold {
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
        Err(_) => {
            return Err(ProxyError::Internal(
                TOOL_OUTPUT_ARCHIVAL_FAILED.to_string(),
            ))
        }
    };

    if cache_allowed {
        state.cache.put_readonly(
            seen_changes,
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
        approval_id: None,
    })
}

/// A gateway approval id: 32 lowercase hex characters.
pub(crate) fn is_approval_id(v: &str) -> bool {
    v.len() == 32
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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

#[cfg(test)]
mod approval_tests {
    //! Backend idea 11 on the proxy side: a call the gateway holds (HTTP 202) comes back as `approval_required`
    //! without a failure-memory entry; the same call with `approval_id` is forwarded with the id; a bad id is
    //! refused before anything is sent; a gateway refusal (HTTP 403) is a permission error.
    use super::*;
    use crate::{FailureMemory, ProxyConfig, ToolCache, Verifier};
    use axum::{routing::post, Router};
    use nexus_airlock::Airlock;
    use nexus_store::{NexusStore, ToolCard};
    use std::sync::{Arc, Mutex};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    async fn fake_gateway(seen: Arc<Mutex<Vec<Value>>>) -> reqwest::Url {
        let app = Router::new().route(
            "/v1/tools/call",
            post(move |Json(body): Json<Value>| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(body.clone());
                    match body.get("approval_id").and_then(Value::as_str) {
                        None => (
                            axum::http::StatusCode::ACCEPTED,
                            Json(json!({ "approval": { "id": ID, "status": "pending" } })),
                        ),
                        Some(ID) => (
                            axum::http::StatusCode::OK,
                            Json(json!({ "result": "written" })),
                        ),
                        Some(_) => (
                            axum::http::StatusCode::FORBIDDEN,
                            Json(json!({ "error": "not approved" })),
                        ),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        reqwest::Url::parse(&format!("http://{addr}")).unwrap()
    }

    fn state(url: reqwest::Url) -> AppState {
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        store
            .upsert_tool_card(&ToolCard {
                id: "fs:note".into(),
                server_name: "fs".into(),
                tool_name: "note".into(),
                capability_tags: String::new(),
                one_line_purpose: "test".into(),
                compact_signature: "note()".into(),
                full_schema_json: "{}".into(),
                side_effect_level: "readonly".into(),
                embedding: None,
            })
            .unwrap();
        AppState {
            config: ProxyConfig {
                mock_ollama: true,
                ..ProxyConfig::default()
            },
            store,
            airlock: Arc::new(Airlock::with_threshold(250)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: Some(crate::server::McpGatewayConfig {
                base_url: url,
                token: "t".repeat(32),
            }),
            vision_cache: Default::default(),
            runtime_tuning: Default::default(),
            offline_policy: Default::default(),
        }
    }

    async fn call(st: &AppState, extra: Value) -> Result<ToolExecuteResponse, ProxyError> {
        let mut body =
            json!({ "tool_name": "fs:note", "session_id": "appr", "args": { "text": "hi" } });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let req: ToolExecuteRequest = serde_json::from_value(body).unwrap();
        let card = st.store.get_tool_card("fs:note").unwrap().unwrap();
        execute_gateway_tool(req, card, st).await
    }

    #[tokio::test]
    async fn held_calls_wait_for_approval_and_run_with_the_id() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let st = state(fake_gateway(seen.clone()).await);
        let held = call(&st, json!({})).await.unwrap();
        assert!(!held.success);
        assert_eq!(held.error.as_deref(), Some("approval_required"));
        assert!(held.summary.contains(ID));
        assert_eq!(
            held.approval_id.as_deref(),
            Some(ID),
            "the id has its own field"
        );
        assert!(!st.failure_memory.is_blocked(
            "appr",
            "fs:note",
            &compute_canonical_args_hash(&json!({ "text": "hi" }))
        ));

        let ran = call(&st, json!({ "approval_id": ID })).await.unwrap();
        assert!(ran.success, "{ran:?}");
        assert_eq!(ran.approval_id, None);
        assert_eq!(seen.lock().unwrap().last().unwrap()["approval_id"], ID);

        let before = seen.lock().unwrap().len();
        assert!(matches!(
            call(&st, json!({ "approval_id": "../x" })).await,
            Err(ProxyError::BadRequest(_))
        ));
        assert_eq!(seen.lock().unwrap().len(), before, "a bad id is never sent");
        let other = "f".repeat(32);
        assert!(matches!(
            call(&st, json!({ "approval_id": other })).await,
            Err(ProxyError::PermissionDenied(_))
        ));
    }

    /// A workflow stops at a held step as paused, not failed, names the approval in that step's result, and passes
    /// on an id that the caller sends with a step. Later steps never run ahead of the held one.
    #[tokio::test]
    async fn a_held_workflow_step_pauses_the_run_and_takes_its_id_back() {
        use crate::routes::workflows::workflows_execute_handler;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let st = state(fake_gateway(seen.clone()).await);
        let run = |steps: Value| {
            let st = st.clone();
            async move {
                let req =
                    serde_json::from_value(json!({ "session_id": "wf", "steps": steps })).unwrap();
                let headers = axum::http::HeaderMap::new();
                let reply = workflows_execute_handler(State(st), headers, Json(req))
                    .await
                    .unwrap();
                let body = axum::body::to_bytes(reply.into_body(), 1 << 20)
                    .await
                    .unwrap();
                serde_json::from_slice::<Value>(&body).unwrap()
            }
        };
        let step = |n: u64| json!({ "tool_name": "fs:note", "args": { "n": n } });
        let mut first = step(1);
        first["approval_id"] = json!(ID);
        let r = run(json!([first, step(2), step(3)])).await;
        assert_eq!(
            (&r["status"], &r["completed_steps"], &r["paused_at_step"]),
            (&json!("paused"), &json!(1), &json!(1)),
            "{r}"
        );
        assert_eq!(r["error"], APPROVAL_REQUIRED);
        assert_eq!(
            r["results"].as_array().unwrap().len(),
            2,
            "step 3 did not run: {r}"
        );
        assert_eq!(r["results"][0]["success"], true);
        assert!(r["results"][0].get("approval_id").is_none());
        assert_eq!(
            (&r["results"][1]["success"], &r["results"][1]["approval_id"]),
            (&json!(false), &json!(ID))
        );
        {
            let sent = seen.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(
                sent[0]["approval_id"], ID,
                "the id of a step goes on to the gateway"
            );
            assert!(sent[1].get("approval_id").is_none());
        }
        // An id in another form stops the run before anything is sent.
        let mut bad = step(4);
        bad["approval_id"] = json!("../x");
        let r = run(json!([bad])).await;
        assert_eq!(
            (&r["status"], &r["completed_steps"]),
            (&json!("failed"), &json!(0)),
            "{r}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn approval_ids_are_exact() {
        assert!(is_approval_id(ID));
        assert!(!is_approval_id(&ID.to_uppercase()));
        assert!(!is_approval_id(&ID[..31]));
    }
}
