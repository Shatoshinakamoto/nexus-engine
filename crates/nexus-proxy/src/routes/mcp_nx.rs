// =============================================================================
// File: crates/nexus-proxy/src/routes/mcp_nx.rs
// Purpose: Opt-in, READ-ONLY MCP-NX tool listing for IDE/ADE clients (P2P-AI-IDE HX-17):
//            GET /v1/nexus/mcp/tools[?server=<name>&class=readonly|write|destructive]
//          returns each registered tool card as {id, server, name, description, input_schema,
//          class, read_only}. It reads the nexus-store tool cards only; it executes nothing,
//          registers nothing and never calls an MCP server.
//          Off by default: unless NEXUS_MCP_NX=1 every call answers 404 mcp_nx_off (NIST CM-7).
// Inputs:  query string (untrusted, allow-listed); the stored tool cards (already validated
//          at registration by mcp_nx::catalog).
// Outputs: JSON. No embeddings, no auth data, no endpoint URLs, no environment values.
// Security controls:
//   - NIST CM-7 / AC-3: opt-in env flag; same management gate as /v1/nexus/db (foreign Origin
//     -> 403 CWE-352; NEXUS_MANAGEMENT_TOKEN -> 401 on missing/wrong token, constant time, CWE-208).
//   - CWE-306: the proxy binds to loopback; the gate adds token + Origin checks on top.
//   - CWE-200 / CWE-209: only name, description, schema and class are returned (ToolCard fields
//     embedding/tags/signature are dropped); errors are fixed strings.
//   - CWE-20: `server` and `class` filters are allow-listed; unknown class -> 400.
//   - CWE-400: output capped at MAX_TOOLS entries (flag `truncated`).
// Dependencies: axum, serde_json, nexus-store (ToolCard); no new crates.
// =============================================================================

use crate::server::AppState;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_store::ToolCard;
use serde::Deserialize;
use serde_json::{json, Value};

/// Most tools one response lists (CWE-400); matches the registry cap in mcp_nx::catalog.
pub const MAX_TOOLS: usize = 8_192;
/// Opt-in env flag for the NTI-110 browser-agent runtime route and virtual MCP-NX tool.
pub const BROWSER_AGENT_ENV: &str = "NEXUS_BROWSER_AGENT";
/// Virtual MCP-NX tool name exposed when `NEXUS_BROWSER_AGENT=1`.
pub const BROWSER_AGENT_TOOL: &str = "browser_agent:run";

/// True when the operator switched the MCP-NX listing on (`NEXUS_MCP_NX=1`).
pub fn mcp_nx_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_MCP_NX").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

/// True when the operator switched the opt-in browser agent route/tool on (`NEXUS_BROWSER_AGENT=1`).
pub fn browser_agent_enabled() -> bool {
    matches!(
        std::env::var(BROWSER_AGENT_ENV).as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

/// What the caller of `browser_agent:run` is told. SECURITY: it never claims that a run waits somewhere: nothing
/// is stored or sent to NEXUS Desktop, so the person would look for a request that does not exist (CWE-451).
const BROWSER_AGENT_BY_HAND: &str = "NEXUS did not start this browser run and did not send it anywhere. The person can type the task and the start page into NEXUS Desktop, Tools, Browser agent, and press Start there (Linux and macOS only).";

/// Virtual MCP-NX card for `browser_agent:run` (NTI-110). It checks a request and starts nothing.
/// Approvals NEVER travel in tool arguments; the person gives them in the native dialogs of NEXUS Desktop.
pub fn browser_agent_tool_entry() -> Value {
    json!({
        "id": BROWSER_AGENT_TOOL,
        "server": "browser_agent",
        "name": "run",
        "description": "Does not start a browser run and does not pass it on: it checks the task and the start page and answers that the person has to type them into NEXUS Desktop, Tools, Browser agent, and press Start there (Linux and macOS only).",
        "input_schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["task", "start_url"],
            "properties": {
                "task": {"type": "string", "minLength": 1, "maxLength": crate::mcp_nx::browser_agent::MAX_TASK_CHARS},
                "start_url": {"type": "string", "minLength": 8, "maxLength": crate::mcp_nx::browser_agent::MAX_URL_CHARS},
            }
        },
        "class": "destructive",
        "read_only": false,
    })
}

/// True if `obj` carries any forbidden caller-controlled approval field (NTI-110, CWE-862).
pub(crate) fn has_forbidden_approval_field(obj: &serde_json::Map<String, Value>) -> bool {
    const FORBIDDEN: &[&str] = &[
        "approve",
        "approved",
        "auto_approve",
        "approval",
        "approval_id",
        "approval_card",
        "mcp_nx_approval",
        "allow_write",
        "allow_destructive",
    ];
    FORBIDDEN.iter().any(|k| obj.contains_key(*k))
}

/// Validates a `browser_agent:run` request body (`task`, `start_url`, and no approval args).
pub(crate) fn validate_browser_agent_request(
    body: &Value,
) -> Result<(String, String), (&'static str, &'static str)> {
    let Some(obj) = body.as_object() else {
        return Err(("invalid", "request body must be a JSON object"));
    };
    if has_forbidden_approval_field(obj) {
        return Err((
            "approval_argument_refused",
            "approvals are never accepted as tool arguments; the person gives them in NEXUS Desktop",
        ));
    }
    let Some(task) = obj
        .get("task")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.chars().count() <= crate::mcp_nx::browser_agent::MAX_TASK_CHARS
                && !s.chars().any(char::is_control)
        })
    else {
        return Err(("invalid", "task must be a non-empty bounded string"));
    };
    let Some(start_url) = obj
        .get("start_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| {
            !u.is_empty()
                && u.chars().count() <= crate::mcp_nx::browser_agent::MAX_URL_CHARS
                && !u.chars().any(char::is_control)
                && (u.starts_with("http://") || u.starts_with("https://"))
        })
    else {
        return Err((
            "invalid",
            "start_url must be a bounded http:// or https:// URL",
        ));
    };
    Ok((task.to_string(), start_url.to_string()))
}

/// Answer to a valid `browser_agent:run` request, for the route and for the tool: 501, because nothing in NEXUS
/// starts a browser run for a caller. `task` and `start_url` are repeated so the caller can show them to the person.
pub(crate) fn browser_agent_not_started(task: &str, start_url: &str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": BROWSER_AGENT_BY_HAND,
            "code": "not_started",
            "status": "not_started",
            "success": false,
            "started": false,
            "tool": BROWSER_AGENT_TOOL,
            "task": task,
            "start_url": start_url,
        })),
    )
        .into_response()
}

/// Current UNIX epoch time in milliseconds.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Shell-only gate for `/v1/nexus/mcp/approvals*` (NTI-103, NIST AC-5).
/// Fails closed (403) when `NEXUS_MCP_NX_APPROVER_TOKEN` is unset or the same as the management token, so the
/// window, a caller or an unconfigured server can never list or release held calls.
pub(crate) fn approver_guard(headers: &HeaderMap) -> Option<Response> {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !crate::server::is_allowed_localhost_origin(origin) {
            return Some(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "cross-origin approver call refused", "code": "cross_origin_refused"})),
                )
                    .into_response(),
            );
        }
    }
    let Some(expected) = crate::mcp_nx::exec_gate::approver_token() else {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "approver token not configured", "code": "approver_token_unconfigured"})),
            )
                .into_response(),
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| {
            headers
                .get("x-nexus-approver-token")
                .and_then(|v| v.to_str().ok())
        });
    if !provided
        .map(|t| token_eq(t.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
    {
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "approver token missing or invalid", "code": "unauthorized"})),
            )
                .into_response(),
        );
    }
    None
}

/// Constant-time byte comparison (CWE-208).
fn token_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Query filters.
#[derive(Debug, Default, Deserialize)]
pub struct ToolsQuery {
    /// Only tools of this server namespace.
    pub server: Option<String>,
    /// Only tools of this side-effect class.
    pub class: Option<String>,
}

/// Management gate (Origin + optional token). Returns a refusal response, or None to proceed.
pub(crate) fn guard(headers: &HeaderMap) -> Option<Response> {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !crate::server::is_allowed_localhost_origin(origin) {
            return Some(
                (StatusCode::FORBIDDEN, Json(json!({"error": "cross-origin management call refused", "code": "cross_origin_refused"})))
                    .into_response(),
            );
        }
    }
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(expected) = expected {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .or_else(|| {
                headers
                    .get("x-nexus-management-token")
                    .and_then(|v| v.to_str().ok())
            });
        if !provided
            .map(|t| token_eq(t.as_bytes(), expected.as_bytes()))
            .unwrap_or(false)
        {
            return Some(
                (StatusCode::UNAUTHORIZED, Json(json!({"error": "management token missing or invalid", "code": "unauthorized"})))
                    .into_response(),
            );
        }
    }
    None
}

/// Public view of one card: drops embedding, tags and signature (CWE-200).
pub fn tool_entry(card: &ToolCard) -> Value {
    // A schema that no longer parses is shown as an empty object schema, never as raw text.
    let schema: Value =
        serde_json::from_str(&card.full_schema_json).unwrap_or_else(|_| json!({"type": "object"}));
    json!({
        "id": card.id,
        "server": card.server_name,
        "name": card.tool_name,
        "description": card.one_line_purpose,
        "input_schema": schema,
        "class": card.side_effect_level,
        "read_only": card.side_effect_level == "readonly",
    })
}

/// Builds the response body from cards and filters. Pure so it is unit-testable.
pub fn listing(cards: &[ToolCard], q: &ToolsQuery) -> Result<Value, &'static str> {
    if let Some(c) = q.class.as_deref() {
        if !["readonly", "write", "destructive"].contains(&c) {
            return Err("class must be readonly|write|destructive");
        }
    }
    let mut out: Vec<Value> = Vec::new();
    let mut truncated = false;
    for c in cards {
        if q.server.as_deref().is_some_and(|s| s != c.server_name) {
            continue;
        }
        if q.class.as_deref().is_some_and(|k| k != c.side_effect_level) {
            continue;
        }
        if out.len() >= MAX_TOOLS {
            truncated = true;
            break;
        }
        out.push(tool_entry(c));
    }
    if browser_agent_enabled()
        && q.server.as_deref().is_none_or(|s| s == "browser_agent")
        && q.class.as_deref().is_none_or(|k| k == "destructive")
    {
        if out.len() >= MAX_TOOLS {
            truncated = true;
        } else {
            out.push(browser_agent_tool_entry());
        }
    }
    Ok(json!({"count": out.len(), "truncated": truncated, "read_only": true, "tools": out}))
}

/// `GET /v1/nexus/mcp/tools`.
pub async fn tools_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ToolsQuery>,
) -> Response {
    if !mcp_nx_enabled() {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "MCP-NX listing is off; start the proxy with NEXUS_MCP_NX=1", "code": "mcp_nx_off"})))
            .into_response();
    }
    if let Some(refusal) = guard(&headers) {
        return refusal;
    }
    let cards = match state.store.list_tool_cards() {
        Ok(c) => c,
        // SECURITY: fixed message, no store internals (CWE-209).
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "tool store unavailable", "code": "store_error"})),
            )
                .into_response()
        }
    };
    match listing(&cards, &q) {
        Ok(v) => Json(v).into_response(),
        Err(m) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": m, "code": "invalid"})),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/mcp/approvals` (NTI-103): lists the held calls to the holder of the approver token only.
pub async fn approvals_list_handler(headers: HeaderMap) -> Response {
    if !crate::mcp_nx::exec_gate::enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "MCP-NX execution gate is off; start with NEXUS_MCP_NX_EXEC=1", "code": "mcp_nx_exec_off"})),
        )
            .into_response();
    }
    if let Some(refusal) = approver_guard(&headers) {
        return refusal;
    }
    let approvals = crate::mcp_nx::exec_gate::list_pending(now_ms());
    Json(json!({"count": approvals.len(), "approvals": approvals})).into_response()
}

/// `POST /v1/nexus/mcp/approvals/decide` (NTI-103): declines a held call, or releases it to run once.
pub async fn approvals_decide_handler(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !crate::mcp_nx::exec_gate::enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "MCP-NX execution gate is off; start with NEXUS_MCP_NX_EXEC=1", "code": "mcp_nx_exec_off"})),
        )
            .into_response();
    }
    if let Some(refusal) = approver_guard(&headers) {
        return refusal;
    }
    let Some(id) = body.get("id").and_then(Value::as_str).filter(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "id must be 32 lowercase hex characters", "code": "invalid"})),
        )
            .into_response();
    };
    match body.get("decision").and_then(Value::as_str) {
        Some("decline") => {
            if crate::mcp_nx::exec_gate::decline_pending(id, now_ms()) {
                Json(json!({"ok": true, "id": id, "decision": "declined"})).into_response()
            } else {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error": "pending approval not found or expired", "code": "not_found"})),
                )
                    .into_response()
            }
        }
        Some("approve") => match crate::mcp_nx::exec_gate::release_pending(id, now_ms()) {
            // SECURITY: the signed card stays in this process; the caller's next try with the id is enough.
            Some(_) => Json(json!({"ok": true, "id": id, "decision": "approved"})).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(
                    json!({"error": "pending approval not found or expired", "code": "not_found"}),
                ),
            )
                .into_response(),
        },
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "decision must be approve or decline", "code": "invalid"})),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/browser-agent/run` (NTI-110): opt-in route that checks a browser run a chat agent asks for.
/// It starts, stores and sends NOTHING: a valid request gets 501 `not_started` with a text that tells the person to
/// type the task into NEXUS Desktop.
pub async fn browser_agent_run_handler(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !browser_agent_enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "browser agent route is off; start with NEXUS_BROWSER_AGENT=1", "code": "browser_agent_off"})),
        )
            .into_response();
    }
    if let Some(refusal) = guard(&headers) {
        return refusal;
    }
    let (task, start_url) = match validate_browser_agent_request(&body) {
        Ok(pair) => pair,
        Err((code, msg)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": msg, "code": code})),
            )
                .into_response();
        }
    };
    browser_agent_not_started(&task, &start_url)
}

#[cfg(test)]
mod nti103_nti110_tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn approver_guard_fails_closed_without_secret_and_checks_token() {
        let mut h = HeaderMap::new();
        std::env::remove_var(crate::mcp_nx::exec_gate::APPROVER_TOKEN_ENV);
        let r = approver_guard(&h).expect("must fail closed");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        std::env::set_var(
            crate::mcp_nx::exec_gate::APPROVER_TOKEN_ENV,
            "shell-only-secret-xyz",
        );
        assert_eq!(
            approver_guard(&h).unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert_eq!(
            approver_guard(&h).unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer shell-only-secret-xyz"),
        );
        assert!(approver_guard(&h).is_none());
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert_eq!(approver_guard(&h).unwrap().status(), StatusCode::FORBIDDEN);
        std::env::remove_var(crate::mcp_nx::exec_gate::APPROVER_TOKEN_ENV);
    }

    #[test]
    fn browser_agent_validation_refuses_approval_arguments_and_bad_urls() {
        assert!(validate_browser_agent_request(&json!({
            "task": "check title",
            "start_url": "https://example.com",
            "approve": true
        }))
        .is_err());
        assert!(validate_browser_agent_request(&json!({
            "task": "check title",
            "start_url": "file:///etc/passwd"
        }))
        .is_err());
        let ok = validate_browser_agent_request(&json!({
            "task": "read page title",
            "start_url": "http://127.0.0.1:8080/"
        }));
        assert!(ok.is_ok());
    }

    /// Before 2026-12-26 the answer said that a run waits for Start in NEXUS Desktop, where nothing arrived.
    #[tokio::test]
    async fn a_browser_run_request_is_never_reported_as_waiting() {
        let reply = browser_agent_not_started("read page title", "http://127.0.0.1:8080/");
        assert_eq!(reply.status(), StatusCode::NOT_IMPLEMENTED);
        let body = axum::body::to_bytes(reply.into_body(), 1 << 16)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["success"], false);
        assert_eq!(v["started"], false);
        assert_eq!(v["status"], "not_started");
        assert_eq!(v["task"], "read page title");
        assert!(v["error"].as_str().unwrap().contains("did not start"));
        let entry = browser_agent_tool_entry().to_string();
        assert!(entry.contains("Does not start"), "{entry}");
    }
}
