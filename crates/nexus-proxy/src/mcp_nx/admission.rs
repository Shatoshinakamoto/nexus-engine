// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/admission.rs
// Purpose: Zero-trust HTTP admission for an MCP-NX tool endpoint (CAP-315), the Rust
//          twin of the TypeScript gateway's request admission:
//            - bind: loopback only unless the operator explicitly opts out;
//            - Host: must be a loopback name (blocks DNS rebinding);
//            - Origin: absent (non-browser client) or on the allow-list (blocks CSRF);
//            - token: a bearer token is REQUIRED and compared in constant time; with
//              no token configured every request is refused (fail closed);
//            - Content-Type must be application/json and Content-Length must be
//              present and under the cap, all checked before the body is read.
//          `admission_middleware` applies the same checks as an axum middleware.
// Inputs:  request metadata from any local process or web page (untrusted).
// Outputs: admit, or (status, fixed error code).
// Security controls: CWE-306 (missing auth), CWE-352 (CSRF), CWE-350/DNS rebinding,
//   CWE-208 (timing), CWE-400 (body cap), NIST AC-3, SC-7, IA-2; OWASP API2/API4.
// Dependencies: axum (already a dependency), std.
// =============================================================================

use super::ct_eq;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

/// Admission settings.
#[derive(Debug, Clone)]
pub struct AdmissionPolicy {
    /// Required bearer token (`None` = refuse everything).
    pub token: Option<Vec<u8>>,
    /// Largest accepted body.
    pub max_body: u64,
    /// Exact allowed Origin values (e.g. `http://127.0.0.1:11435`).
    pub allowed_origins: BTreeSet<String>,
    /// Operator opt-out of loopback-only binding.
    pub allow_non_loopback_bind: bool,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            token: None,
            max_body: 1024 * 1024,
            allowed_origins: BTreeSet::new(),
            allow_non_loopback_bind: false,
        }
    }
}

/// Request facts needed for admission.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Host header.
    pub host: Option<&'a str>,
    /// Origin header.
    pub origin: Option<&'a str>,
    /// Content-Type header.
    pub content_type: Option<&'a str>,
    /// Content-Length header (parsed).
    pub content_length: Option<u64>,
    /// Authorization header.
    pub authorization: Option<&'a str>,
}

/// Refuses a non-loopback listen address unless the operator opted out.
pub fn check_bind(addr: &SocketAddr, policy: &AdmissionPolicy) -> Result<(), &'static str> {
    if addr.ip().is_loopback() || policy.allow_non_loopback_bind {
        Ok(())
    } else {
        Err("refusing to bind a non-loopback address")
    }
}

fn host_is_loopback(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':')
            .map(|(n, p)| {
                if p.bytes().all(|b| b.is_ascii_digit()) {
                    n
                } else {
                    h.as_str()
                }
            })
            .unwrap_or(&h)
    };
    matches!(name, "127.0.0.1" | "localhost" | "::1")
}

/// Applies every admission rule. Returns the HTTP status and a fixed code on refusal.
pub fn admit(policy: &AdmissionPolicy, m: &RequestMeta<'_>) -> Result<(), (u16, &'static str)> {
    // SECURITY: DNS rebinding — a page on evil.example resolved to 127.0.0.1 still sends
    // Host: evil.example (CWE-350).
    if !m.host.is_some_and(host_is_loopback) {
        return Err((421, "host_not_loopback"));
    }
    // SECURITY: browsers always send Origin on cross-site POSTs (CWE-352).
    if let Some(o) = m.origin {
        if !policy.allowed_origins.contains(o) {
            return Err((403, "origin_refused"));
        }
    }
    let Some(token) = policy.token.as_deref().filter(|t| !t.is_empty()) else {
        return Err((503, "admission_token_not_configured"));
    };
    let presented = m
        .authorization
        .and_then(|a| a.strip_prefix("Bearer "))
        .unwrap_or("");
    // SECURITY: constant-time compare (CWE-208).
    if !ct_eq(presented.as_bytes(), token) {
        return Err((401, "unauthorized"));
    }
    if m.method.eq_ignore_ascii_case("POST") || m.method.eq_ignore_ascii_case("PUT") {
        let ct = m
            .content_type
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if ct != "application/json" {
            return Err((415, "content_type_must_be_json"));
        }
        match m.content_length {
            None => return Err((411, "content_length_required")),
            Some(n) if n > policy.max_body => return Err((413, "body_too_large")),
            _ => {}
        }
    }
    Ok(())
}

/// axum middleware form of [`admit`]; runs before any body extractor.
pub async fn admission_middleware(
    State(policy): State<Arc<AdmissionPolicy>>,
    req: Request,
    next: Next,
) -> Response {
    let h = req.headers();
    let get = |n: header::HeaderName| h.get(n).and_then(|v| v.to_str().ok());
    let meta = RequestMeta {
        method: req.method().as_str(),
        host: get(header::HOST),
        origin: get(header::ORIGIN),
        content_type: get(header::CONTENT_TYPE),
        content_length: get(header::CONTENT_LENGTH).and_then(|v| v.parse().ok()),
        authorization: get(header::AUTHORIZATION),
    };
    match admit(&policy, &meta) {
        Ok(()) => next.run(req).await,
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::FORBIDDEN),
            Json(serde_json::json!({"error": msg})),
        )
            .into_response(),
    }
}
