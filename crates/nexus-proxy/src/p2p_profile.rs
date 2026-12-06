//! File: crates/nexus-proxy/src/p2p_profile.rs
//! Security: NIST SP 800-53 AC-3 / SC-7, OWASP ASVS L2, CWE-287, CWE-918.
//!
//! Purpose: nexus-proxy's side of the P2P-AI profile (backend idea 13). The shared rules (token, deny-by-default
//! routes, fresh sessions, limits, handshake) are in the `nexus-p2p-profile` crate; this file lists the routes the
//! proxy serves in the profile and adds `POST /api/pull`, which only the proxy can pass through to Ollama.
//!
//! Security: see the `nexus-p2p-profile` crate notes; the pull rules are on [`api_pull_handler`].

use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

pub use nexus_p2p_profile::*;

/// Routes a node calls (C4) plus the handshake (C6). Everything else answers 404 in the profile.
pub const PROXY_ROUTES: &[&str] = &[
    "/health",
    "/nexus/p2p/profile",
    "/api/version",
    "/api/tags",
    "/api/show",
    "/api/ps",
    "/api/chat",
    "/api/generate",
    "/api/embed",
    "/api/pull",
    "/v1/chat/completions",
    "/v1/models",
];

/// Routes whose JSON body gets a fresh server-made session id (C1).
pub const PROXY_SESSION_ROUTES: &[&str] = &[
    "/api/chat",
    "/api/generate",
    "/api/embed",
    "/v1/chat/completions",
];

/// Feature names of the proxy's handshake.
pub const PROXY_FEATURES: &[&str] = &[
    "stateless",
    "tool-calls-out",
    "os-prefixed-tools",
    "stage-toolcards",
    "ollama-routes",
    "pull",
    "bearer-token",
    "limits",
    // LIC-10b: `nexus_licence_pool` is checked and forwarded to the runtime only, refused for Ollama-served models.
    nexus_p2p_profile::LICENCE_POOL_FEATURE,
];

/// `POST /api/pull` in the profile (C4): passed through to Ollama, which checks each layer's digest; the answer
/// (a stream of progress lines) is passed back as it comes. Mock mode answers 501 with code `pull_unavailable`.
/// With the profile off the route answers 404, so the proxy's surface is unchanged.
///
/// # Security
/// Only `model`/`name` (an Ollama model name, at most 200 characters of a safe set) and `stream` are forwarded;
/// `insecure: true` (pull without TLS checks) is refused (CWE-295). Fixed error texts (CWE-209).
pub async fn api_pull_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    Json(body): Json<Value>,
) -> Response {
    if active().is_none() {
        return refuse(StatusCode::NOT_FOUND, "not found");
    }
    if body.get("insecure").and_then(Value::as_bool) == Some(true) {
        return refuse(StatusCode::BAD_REQUEST, "insecure pulls are refused");
    }
    let Some(model) = body
        .get("model")
        .or_else(|| body.get("name"))
        .and_then(Value::as_str)
        .filter(|m| {
            !m.is_empty()
                && m.len() <= 200
                && m.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/')
                })
                && !m.contains("..")
        })
    else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "model must be an Ollama model name",
        );
    };
    if state.config.mock_ollama {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "pulling models is not available in mock mode", "code": "pull_unavailable" })),
        )
            .into_response();
    }
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(true);
    let url = format!("{}/api/pull", state.config.ollama_url.trim_end_matches('/'));
    if let Err(e) = state.gate_upstream(&url).await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": e.to_string(), "code": "offline_blocked" })),
        )
            .into_response();
    }
    let upstream = state
        .http_client
        .post(url)
        .timeout(std::time::Duration::from_secs(4 * 3600))
        .json(&json!({ "model": model, "stream": stream }))
        .send()
        .await;
    match upstream {
        Ok(r) if r.status().is_success() => {
            let ct = r
                .headers()
                .get(header::CONTENT_TYPE)
                .cloned()
                .unwrap_or_else(|| axum::http::HeaderValue::from_static("application/x-ndjson"));
            let mut resp = Body::from_stream(r.bytes_stream()).into_response();
            resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            resp
        }
        Ok(r) => refuse(
            StatusCode::BAD_GATEWAY,
            if r.status().as_u16() == 404 {
                "model not found upstream"
            } else {
                "upstream pull failed"
            },
        ),
        Err(_) => refuse(StatusCode::BAD_GATEWAY, "upstream Ollama is unavailable"),
    }
}
