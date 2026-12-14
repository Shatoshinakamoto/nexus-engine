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

/// True when the operator switched the MCP-NX listing on (`NEXUS_MCP_NX=1`).
pub fn mcp_nx_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_MCP_NX").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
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
        if q.server.as_deref().map_or(false, |s| s != c.server_name) {
            continue;
        }
        if q.class
            .as_deref()
            .map_or(false, |k| k != c.side_effect_level)
        {
            continue;
        }
        if out.len() >= MAX_TOOLS {
            truncated = true;
            break;
        }
        out.push(tool_entry(c));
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
