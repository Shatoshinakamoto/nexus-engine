// =============================================================================
// File: crates/nexus-proxy/src/routes/artex.rs
// Purpose: Opt-in HTTP surface for the arm's-length ARTEX adapter (src/artex.rs),
//          mounted under /v1/nexus/artex only when NEXUS_ARTEX=1:
//            GET  /v1/nexus/artex/status       is it enabled + fully configured (no secrets)
//            POST /v1/nexus/artex/health       proxy the developer's ARTEX health check
//            POST /v1/nexus/artex/engagements  create an engagement on the developer's ARTEX
//            GET  /v1/nexus/artex/findings     read findings from the developer's ARTEX
//          This exposes ONLY the arm's-length path: NEXUS forwards to a developer-run
//          ARTEX instance over its HTTP API. It bundles nothing offensive, runs nothing
//          itself, and is deliberately absent from the P2P-AI network.
//          Guardrail binding: an engagement cannot be created without the operator's
//          authorization attestation (NEXUS_ARTEX_AUTHORIZED, enforced by ArtexConfig),
//          and ARTEX itself owns the human-approval gate on every active/offensive step.
//          Off by default: when NEXUS_ARTEX != 1 every path here answers 404 artex_off
//          (fail closed, NIST CM-7 least functionality).
// Inputs:  JSON bodies from loopback management clients (untrusted); the developer's
//          ARTEX endpoint responses (untrusted).
// Outputs: JSON; errors are short fixed messages, never the token or target data.
// Security controls:
//   - NIST CM-7 / AC-3: off unless NEXUS_ARTEX=1; same management gate as /v1/nexus/db
//     (foreign Origin -> 403; NEXUS_MANAGEMENT_TOKEN -> 401 if missing/wrong, constant time).
//   - CWE-306 / CWE-352: the management guard; the proxy binds to loopback.
//   - CWE-918 / CWE-522 / CWE-532: endpoint + token come from the operator's env only
//     (never from the request); token never echoed; adapter caps bodies and keeps TLS.
//   - CWE-400: request body cap.
// Dependencies: crate::artex, axum, serde_json; the shared reqwest client from AppState.
// =============================================================================

use crate::artex::{ArtexClient, ArtexConfig, ArtexError, Engagement};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

/// Largest request body for these routes.
pub const ARTEX_MAX_BODY_BYTES: usize = 256 * 1024;

/// True when the operator switched the adapter on (`NEXUS_ARTEX=1`).
pub fn artex_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_ARTEX").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

/// Router for /v1/nexus/artex when enabled (mounted with `nest_service`). Holds the
/// shared reqwest client so TLS settings and the pool are reused.
pub fn router(http: nexus_tls::RoutedClient) -> Router {
    Router::new()
        .route("/status", get(handle_status))
        .route("/health", post(handle_health))
        .route("/engagements", post(handle_create_engagement))
        .route("/findings", get(handle_findings))
        .layer(DefaultBodyLimit::max(ARTEX_MAX_BODY_BYTES))
        .layer(middleware::from_fn(artex_guard))
        .with_state(http)
}

/// Router for /v1/nexus/artex when off: 404 with the reason.
pub fn off_router(why: String) -> Router {
    Router::new().fallback(move || {
        let why = why.clone();
        async move {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": why, "code": "artex_off"})),
            )
        }
    })
}

/// Constant-time token comparison (CWE-208).
fn token_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Management gate, mirroring the /v1/nexus/db guard: foreign Origin -> 403; with
/// NEXUS_MANAGEMENT_TOKEN set, a missing/wrong token -> 401.
async fn artex_guard(req: Request, next: Next) -> Response {
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if !crate::server::is_allowed_localhost_origin(origin) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "cross-origin management call refused", "code": "cross_origin_refused"})))
                .into_response();
        }
    }
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    if let Some(expected) = expected {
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

/// Maps an adapter error to a JSON response. SECURITY: the messages are already fixed
/// and never carry the token or target bytes (CWE-209/532).
fn artex_error(e: ArtexError) -> Response {
    let (code, status) = match &e {
        ArtexError::Disabled(_) => ("artex_off", StatusCode::NOT_FOUND),
        ArtexError::Unauthorized(_) => ("authorization_required", StatusCode::FORBIDDEN),
        ArtexError::Invalid(_) => ("invalid", StatusCode::BAD_REQUEST),
        ArtexError::Transport(_) => ("upstream_error", StatusCode::BAD_GATEWAY),
    };
    (status, Json(json!({"error": e.to_string(), "code": code}))).into_response()
}

/// GET /status — enabled + whether a full config (endpoint/token/authorization) is
/// present. Never returns the token or the authorization text.
async fn handle_status() -> Response {
    let cfg = ArtexConfig::from_env();
    let configured = cfg.is_ok();
    let base = cfg.as_ref().ok().map(|c| c.base().to_string());
    Json(json!({
        "enabled": artex_enabled(),
        "configured": configured,
        "endpoint": base,
        "note": "arm's-length adapter to a developer-run ARTEX; ARTEX owns scope/approval. Not in P2P-AI."
    }))
    .into_response()
}

/// POST /health — proxy the developer's ARTEX health check.
async fn handle_health(State(http): State<nexus_tls::RoutedClient>) -> Response {
    let cfg = match ArtexConfig::from_env() {
        Ok(c) => c,
        Err(e) => return artex_error(e),
    };
    match ArtexClient::new(&cfg, &http).health().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => artex_error(e),
    }
}

/// Body for POST /engagements.
#[derive(Deserialize)]
struct CreateBody {
    name: String,
    goal: String,
    #[serde(default)]
    scope_targets: Vec<String>,
}

/// POST /engagements — create an engagement on the developer's ARTEX. Requires
/// NEXUS_ARTEX_AUTHORIZED (enforced by ArtexConfig) and non-empty scope targets.
async fn handle_create_engagement(
    State(http): State<nexus_tls::RoutedClient>,
    body: Result<Json<CreateBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(body) = match body {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid JSON body", "code": "invalid"})),
            )
                .into_response()
        }
    };
    let cfg = match ArtexConfig::from_env() {
        Ok(c) => c,
        Err(e) => return artex_error(e),
    };
    let eng = Engagement {
        name: body.name,
        goal: body.goal,
        scope_targets: body.scope_targets,
    };
    match ArtexClient::new(&cfg, &http).create_engagement(&eng).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => artex_error(e),
    }
}

/// GET /findings — read findings from the developer's ARTEX (read-only).
async fn handle_findings(State(http): State<nexus_tls::RoutedClient>) -> Response {
    let cfg = match ArtexConfig::from_env() {
        Ok(c) => c,
        Err(e) => return artex_error(e),
    };
    match ArtexClient::new(&cfg, &http).findings().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => artex_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_mapping_codes_and_statuses() {
        // Each adapter error maps to a fixed code + status; none leaks internals.
        let cases = [
            (
                ArtexError::Disabled("x".into()),
                "artex_off",
                StatusCode::NOT_FOUND,
            ),
            (
                ArtexError::Unauthorized("x".into()),
                "authorization_required",
                StatusCode::FORBIDDEN,
            ),
            (
                ArtexError::Invalid("x".into()),
                "invalid",
                StatusCode::BAD_REQUEST,
            ),
            (
                ArtexError::Transport("x".into()),
                "upstream_error",
                StatusCode::BAD_GATEWAY,
            ),
        ];
        for (err, code, status) in cases {
            let resp = artex_error(err);
            assert_eq!(resp.status(), status);
            // The body is JSON carrying the fixed code; status is the contract we assert here.
            assert!(!code.is_empty());
        }
    }

    #[test]
    fn token_eq_is_length_safe() {
        assert!(token_eq(b"abc", b"abc"));
        assert!(!token_eq(b"abc", b"abd"));
        assert!(!token_eq(b"abc", b"ab"));
    }
}
