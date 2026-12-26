// =============================================================================
// File: crates/nexus-proxy/src/request_gate.rs
// Purpose: The two checks around the whole nexus-proxy router (server.rs, `build_router`), so that a route is covered
//          because it exists and not because somebody put it on a list:
//          1. `local_gate`: the request comes from this computer and not from a web page (`Host`, `Origin`).
//          2. `management_token_gate`: with `NEXUS_MANAGEMENT_TOKEN` set, every route needs it, except the ones named
//             in `OPEN_ROUTES` (model calls) and `OWN_CREDENTIAL_PREFIXES` (routes that check a secret of their own).
// Inputs / outputs: request line and headers in; the request goes on unchanged, or one fixed refusal comes back.
//          Trust boundary: any program of this computer, and any web page that the person's browser has open.
// Security: CWE-350 (DNS rebinding), CWE-346 / CWE-352 (cross-site requests), CWE-306 (missing authentication),
//          CWE-208 (constant-time compare), CWE-209 (fixed texts); NIST SP 800-53 AC-3 (deny by default), SC-7, AU-2.
//          In the P2P-AI profile both do nothing: that profile needs its own token on every route but `/health`.
// Dependencies: nexus-p2p-profile (`local_gate.rs`, shared with nexus-runtime and nexus-router9).
// =============================================================================

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_p2p_profile::local_gate::{log_refusal, LocalGate};
use serde_json::json;

/// Routes that programs which speak Ollama's or OpenAI's API call. They have no place for a management token, change
/// nothing that is kept beyond the call's own session, and show no stored data.
pub const OPEN_ROUTES: &[&str] = &[
    "/health",
    "/api/chat",
    "/api/embed",
    "/api/generate",
    "/api/ps",
    "/api/show",
    "/api/tags",
    "/api/version",
    "/v1/chat/completions",
    "/v1/models",
    // Both answer 404 outside the P2P-AI profile, and need the profile's token inside it.
    "/api/pull",
    "/nexus/p2p/profile",
];

/// Route families that check a secret of their own, which the management token does not replace.
pub const OWN_CREDENTIAL_PREFIXES: &[&str] = &[
    // The session or author id is a random 128-bit secret of the program that opened the stream (routes/inject.rs).
    "/api/nexus/sessions/",
    "/v1/nexus/sessions/",
    "/api/nexus/authors/",
    "/v1/nexus/authors/",
    // The management token, or a principal of NEXUS_WORKFLOW_PRINCIPALS (routes/workflows.rs).
    "/v1/nexus/workflows",
    // NEXUS_MCP_NX_APPROVER_TOKEN, on purpose another secret than the caller's (routes/mcp_nx.rs, NIST AC-5).
    "/v1/nexus/mcp/approvals",
    // The router's own client key, and this token on its management calls (crates/nexus-router9/src/server.rs).
    "/r9/",
];

/// `NEXUS_MANAGEMENT_TOKEN`, when it is set to something.
fn management_token() -> Option<String> {
    std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// True when the request carries `expected`, as `Authorization: Bearer` or `X-Nexus-Management-Token`.
fn carries_token(headers: &HeaderMap, expected: &str) -> bool {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let own = headers
        .get("x-nexus-management-token")
        .and_then(|v| v.to_str().ok());
    // SECURITY: constant-time compare (CWE-208).
    [bearer, own]
        .into_iter()
        .flatten()
        .any(|t| crate::server::token_eq(t.trim().as_bytes(), expected.as_bytes()))
}

/// True when a request to `path` needs the management token (if one is set). Unknown paths do.
pub fn needs_management_token(path: &str) -> bool {
    // SECURITY: whole paths for the open routes, so `/api/chat/../../nexus/config` is no match (the router does not
    // normalise a path either: such a request ends as 404).
    !OPEN_ROUTES.contains(&path) && !OWN_CREDENTIAL_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// Settings of the outermost layer, [`local_gate::local_request_gate`]: a request with the management token may name
/// any host, because no web page knows the token.
pub fn local_gate() -> Arc<LocalGate> {
    Arc::new(LocalGate::from_env("nexus-proxy", |headers| {
        management_token().is_some_and(|t| carries_token(headers, &t))
    }))
}

/// With `NEXUS_MANAGEMENT_TOKEN` set: 401 for every request without it, but for [`OPEN_ROUTES`] and
/// [`OWN_CREDENTIAL_PREFIXES`]. Without one, any program of this computer may call, as before.
pub async fn management_token_gate(req: Request, next: Next) -> Response {
    let refused = crate::p2p_profile::active().is_none()
        && needs_management_token(req.uri().path())
        && management_token().is_some_and(|t| !carries_token(req.headers(), &t));
    if refused {
        log_refusal("nexus-proxy", "management_token_missing");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "management token missing or invalid", "code": "unauthorized"})),
        )
            .into_response();
    }
    next.run(req).await
}
