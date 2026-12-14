// =============================================================================
// File: crates/nexus-proxy/src/routes/swarm.rs
// Purpose: NXLLM N4 exit gate - serve a swarm (pipeline-split) model over the proxy. The proxy forwards
//          POST /v1/nexus/swarm/chat/completions to the native NEXUS runtime it fronts (`runtime_url`), which
//          runs the layers split across peers (SWM-11). JSON and SSE answers are streamed back unchanged.
//          Available only when the proxy has a runtime upstream; otherwise 404 swarm_off (fail closed).
// Inputs:  JSON body from a loopback management client (untrusted, size-capped, must be a JSON object);
//          the runtime's answer (local, streamed through as bytes).
// Outputs: the runtime's status, content type and body; fixed JSON errors of our own.
// Security controls:
//   - NIST AC-3 / CWE-306 / CWE-352: the same management gate as /v1/nexus/db and /v1/nexus/artex (foreign
//     Origin -> 403; with NEXUS_MANAGEMENT_TOKEN set, a missing/wrong token -> 401, constant-time compare). A swarm
//     run spends other people's machines, so it is never an anonymous route.
//   - CWE-918: the destination is the operator's configured `runtime_url` (validated at start: HTTP(S), no
//     credentials/query/fragment, loopback unless explicitly allowed) plus a fixed path - nothing from the request.
//   - CWE-522: the token sent to the runtime comes from the operator's env (NEXUS_RUNTIME_MANAGEMENT_TOKEN, else
//     NEXUS_MANAGEMENT_TOKEN), is sent only to that upstream, and is never echoed or logged.
//   - UNX-SEC-13: the offline switch is checked before the outbound call (AppState::gate_upstream).
//   - CWE-400: request body cap (1 MiB), bounded overall time (STREAM_MAX), JSON-object check before forwarding.
//   - CWE-209: upstream transport errors become a fixed 502 message.
// Dependencies: axum, reqwest (shared client in AppState), serde_json.
// =============================================================================

use crate::server::AppState;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Largest request body forwarded to the swarm route.
pub const SWARM_MAX_BODY_BYTES: usize = 1024 * 1024;
/// The runtime's swarm chat path (fixed; never taken from the request).
pub const SWARM_CHAT_PATH: &str = "/v1/nexus/swarm/chat/completions";

/// Constant-time token comparison (CWE-208).
fn token_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn env_token(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Management gate (mirrors the db/artex guards): foreign Origin -> 403; with NEXUS_MANAGEMENT_TOKEN set, a
/// missing or wrong token -> 401.
pub async fn swarm_guard(req: Request, next: Next) -> Response {
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if !crate::server::is_allowed_localhost_origin(origin) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-origin management call refused", "code": "cross_origin_refused"})),
            )
                .into_response();
        }
    }
    if let Some(expected) = env_token("NEXUS_MANAGEMENT_TOKEN") {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .or_else(|| {
                req.headers()
                    .get("x-nexus-management-token")
                    .and_then(|v| v.to_str().ok())
            });
        if !provided
            .map(|t| token_eq(t.as_bytes(), expected.as_bytes()))
            .unwrap_or(false)
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(
                    json!({"error": "management token missing or invalid", "code": "unauthorized"}),
                ),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn err(status: StatusCode, msg: &str, code: &str) -> Response {
    (status, Json(json!({"error": msg, "code": code}))).into_response()
}

/// `POST /v1/nexus/swarm/chat/completions`: forward to the runtime's swarm route and stream the answer back.
///
/// Preconditions: the management gate ran (route layer). Errors: 404 `swarm_off` without a runtime upstream,
/// 400 `invalid` for a body that is not a JSON object, 403 when the offline switch blocks the upstream, 502
/// `upstream_error` when the runtime cannot be reached.
pub async fn swarm_chat_handler(
    State(state): State<AppState>,
    _headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(base) = state.config.runtime_url.as_deref() else {
        return err(
            StatusCode::NOT_FOUND,
            "the swarm route needs the native runtime upstream; start the proxy with --runtime-url",
            "swarm_off",
        );
    };
    // SECURITY: forward only a JSON object (CWE-20); the runtime validates the fields itself.
    match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(v) if v.is_object() => {}
        _ => {
            return err(
                StatusCode::BAD_REQUEST,
                "the body must be a JSON object",
                "invalid",
            )
        }
    }
    let url = format!("{}{}", base.trim_end_matches('/'), SWARM_CHAT_PATH);
    // SECURITY: the offline switch applies to this outbound call too (UNX-SEC-13).
    if let Err(e) = state.gate_upstream(&url).await {
        return e.into_response();
    }
    let mut rb = state
        .http_client
        .post(&url)
        .header(header::CONTENT_TYPE, "application/json")
        .timeout(crate::routes::inject::STREAM_MAX)
        .body(body);
    // SECURITY: the runtime's management token comes from the operator's env, never from the request (CWE-522).
    if let Some(t) =
        env_token("NEXUS_RUNTIME_MANAGEMENT_TOKEN").or_else(|| env_token("NEXUS_MANAGEMENT_TOKEN"))
    {
        rb = rb.bearer_auth(t);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        // SECURITY: fixed message; the transport error may name hosts or ports (CWE-209).
        Err(_) => {
            return err(
                StatusCode::BAD_GATEWAY,
                "the runtime did not answer the swarm request",
                "upstream_error",
            )
        }
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let ctype = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|c| c.starts_with("application/json") || c.starts_with("text/event-stream"))
        .unwrap_or("application/json")
        .to_string();
    let mut out = Response::new(Body::from_stream(resp.bytes_stream()));
    *out.status_mut() = status;
    if let Ok(v) = ctype.parse() {
        out.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_compare_is_exact() {
        assert!(token_eq(b"abc", b"abc"));
        assert!(!token_eq(b"abc", b"abd"));
        assert!(!token_eq(b"abc", b"abcd"));
    }
}
