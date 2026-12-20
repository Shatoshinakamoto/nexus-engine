// =============================================================================
// File: crates/nexus-proxy/src/routes/rustyfiles.rs
// Purpose: Opt-in full-stack HTTP surface for native RustyFiles MCP policy &
//          cross-platform exec (`mcp_nx::rustyfiles`), mounted under
//          `/v1/nexus/rustyfiles` when `NEXUS_RUSTYFILES=1`:
//            GET  /v1/nexus/rustyfiles/policy   read current RustyFilesPolicy
//            POST /v1/nexus/rustyfiles/policy   update RustyFilesPolicy rules
//            POST /v1/nexus/rustyfiles/resolve  resolve AccessMode for a path
//            POST /v1/nexus/rustyfiles/exec     execute allowlisted command
// Security Controls:
//   - NIST CM-7 / AC-3: off unless NEXUS_RUSTYFILES=1; management-guarded
//     (foreign Origin -> 403; NEXUS_MANAGEMENT_TOKEN -> 401 constant time).
//   - CWE-22 / CWE-78 / CWE-400: 256 KiB body cap, lexical traversal refusal,
//     allowlisted programs & ExecAllowed directory gate.
// =============================================================================

use crate::mcp_nx::rustyfiles::{FolderRule, RustyFilesPolicy};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

pub const RUSTYFILES_MAX_BODY_BYTES: usize = 256 * 1024;

pub fn rustyfiles_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_RUSTYFILES").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

#[derive(Clone, Default)]
pub struct RustyFilesState {
    policy: Arc<RwLock<RustyFilesPolicy>>,
}

pub fn router() -> Router {
    Router::new()
        .route("/policy", get(handle_get_policy).post(handle_set_policy))
        .route("/resolve", post(handle_resolve))
        .route("/exec", post(handle_exec))
        .with_state(RustyFilesState::default())
        .layer(DefaultBodyLimit::max(RUSTYFILES_MAX_BODY_BYTES))
        .layer(middleware::from_fn(management_guard))
}

pub fn off_router(reason: String) -> Router {
    let msg = Arc::new(reason);
    Router::new()
        .fallback(move || {
            let m = Arc::clone(&msg);
            async move {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "ok": false, "error": *m })),
                )
            }
        })
        .layer(middleware::from_fn(management_guard))
}

/// Returns the configured management token, or `None` when it is unset/empty.
fn management_token() -> Option<String> {
    std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
}

async fn management_guard(req: Request, next: Next) -> Response {
    if req.headers().get(header::ORIGIN).is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "cross-origin management request refused" })),
        )
            .into_response();
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    // SECURITY (CWE-306 / NIST AC-3, deny-by-default): mutating and exec routes
    // require a configured management token. Previously, when
    // NEXUS_MANAGEMENT_TOKEN was unset the token check was skipped entirely, so
    // any non-browser local process could rewrite the policy and grant itself
    // ExecAllowed. Now those routes fail closed when no token is set.
    let is_privileged =
        method != axum::http::Method::GET && (path.ends_with("/policy") || path.ends_with("/exec"));
    match management_token() {
        Some(expected) => {
            let provided = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .unwrap_or("");
            if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "ok": false, "error": "unauthorized" })),
                )
                    .into_response();
            }
        }
        None if is_privileged => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "NEXUS_MANAGEMENT_TOKEN must be set to change policy or exec"
                })),
            )
                .into_response();
        }
        None => {}
    }
    next.run(req).await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn handle_get_policy(State(st): State<RustyFilesState>) -> impl IntoResponse {
    let guard = st.policy.read().expect("rwlock");
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "policy": *guard })),
    )
}

#[derive(Deserialize)]
struct SetPolicyReq {
    rules: Vec<FolderRule>,
    allowed_programs: Option<Vec<String>>,
}

async fn handle_set_policy(
    State(st): State<RustyFilesState>,
    Json(req): Json<SetPolicyReq>,
) -> impl IntoResponse {
    let mut guard = st.policy.write().expect("rwlock");
    guard.rules = req.rules;
    if let Some(progs) = req.allowed_programs {
        guard.allowed_programs = progs;
    }
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "policy": *guard })),
    )
}

#[derive(Deserialize)]
struct ResolveReq {
    path: String,
}

async fn handle_resolve(
    State(st): State<RustyFilesState>,
    Json(req): Json<ResolveReq>,
) -> impl IntoResponse {
    let guard = st.policy.read().expect("rwlock");
    match guard.resolve_access(&PathBuf::from(&req.path)) {
        Ok((mode, max_bytes)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "mode": mode, "max_file_bytes": max_bytes })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

#[derive(Deserialize)]
struct ExecReq {
    workdir: String,
    program: String,
    #[serde(default)]
    args: Vec<String>,
}

async fn handle_exec(
    State(st): State<RustyFilesState>,
    Json(req): Json<ExecReq>,
) -> impl IntoResponse {
    let guard = st.policy.read().expect("rwlock");
    match guard.exec_command(&PathBuf::from(&req.workdir), &req.program, &req.args) {
        Ok(res) => (StatusCode::OK, Json(json!({ "ok": true, "result": res }))),
        Err(e) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_nx::rustyfiles::AccessMode;

    #[test]
    fn default_policy_starts_deny_by_default() {
        let st = RustyFilesState::default();
        let guard = st.policy.read().unwrap();
        let (mode, _) = guard
            .resolve_access(&PathBuf::from("/some/random/file.txt"))
            .unwrap();
        assert_eq!(mode, AccessMode::Denied);
    }
}
