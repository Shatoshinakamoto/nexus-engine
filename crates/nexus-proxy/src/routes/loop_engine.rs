// =============================================================================
// File: crates/nexus-proxy/src/routes/loop_engine.rs
// Purpose: Opt-in full-stack HTTP surface for Loop Engineering, Ralph-Loop &
//          LoopTroop (`mcp_nx::loop_engine`), mounted under `/v1/nexus/loop`
//          when `NEXUS_LOOP_ENGINE=1`:
//            GET  /v1/nexus/loop/sessions           list loop sessions
//            POST /v1/nexus/loop/session/start      create session + audit()
//            POST /v1/nexus/loop/session/step       advance one iteration
//            GET  /v1/nexus/loop/session/:id/state  fetch STATE.md & audit
// Security Controls:
//   - NIST CM-7 / AC-3: off unless NEXUS_LOOP_ENGINE=1; management-guarded.
//   - CWE-400: 256 KiB body cap, at most 32 live sessions.
// =============================================================================

use crate::mcp_nx::loop_engine::{OrchestrationRateFilter, RalphLoopSession};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const LOOP_MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_SESSIONS: usize = 32;

pub fn loop_engine_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_LOOP_ENGINE").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

#[derive(Clone, Default)]
pub struct LoopEngineState {
    sessions: Arc<Mutex<HashMap<String, RalphLoopSession>>>,
    seq: Arc<Mutex<u64>>,
}

pub fn router() -> Router {
    Router::new()
        .route("/sessions", get(handle_list))
        .route("/session/start", post(handle_start))
        .route("/session/step", post(handle_step))
        .route("/session/:id/state", get(handle_state))
        .with_state(LoopEngineState::default())
        .layer(DefaultBodyLimit::max(LOOP_MAX_BODY_BYTES))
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

async fn management_guard(req: Request, next: Next) -> Response {
    if req.headers().get(header::ORIGIN).is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "cross-origin management request refused" })),
        )
            .into_response();
    }
    if let Ok(expected) = std::env::var("NEXUS_MANAGEMENT_TOKEN") {
        if !expected.is_empty() {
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

async fn handle_list(State(st): State<LoopEngineState>) -> impl IntoResponse {
    let guard = st.sessions.lock().expect("mutex");
    let items: Vec<_> = guard.values().cloned().collect();
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "sessions": items })),
    )
}

#[derive(Deserialize)]
struct StartReq {
    goal: String,
    worktree_branch: String,
    #[serde(default)]
    pending_steps: Vec<String>,
    maker_model: Option<String>,
    checker_model: Option<String>,
    rate_filter: Option<OrchestrationRateFilter>,
}

async fn handle_start(
    State(st): State<LoopEngineState>,
    Json(req): Json<StartReq>,
) -> impl IntoResponse {
    let mut seq = st.seq.lock().expect("mutex");
    *seq = seq.saturating_add(1);
    let id = format!("loop-{}", *seq);
    drop(seq);

    let mut sess = RalphLoopSession::new(&id, &req.goal, &req.worktree_branch, req.pending_steps);
    if let Some(m) = req.maker_model {
        sess.maker_model = m;
    }
    if let Some(c) = req.checker_model {
        sess.checker_model = c;
    }
    if let Some(rf) = req.rate_filter {
        sess.rate_filter = rf;
    }
    let audit = sess.audit();

    let mut guard = st.sessions.lock().expect("mutex");
    if guard.len() >= MAX_SESSIONS {
        if let Some(oldest) = guard.keys().next().cloned() {
            guard.remove(&oldest);
        }
    }
    guard.insert(id.clone(), sess.clone());
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "session": sess, "audit": audit })),
    )
}

#[derive(Deserialize)]
struct StepReq {
    session_id: String,
    tokens_used: u64,
    usd_cents: u64,
    checker_passed: bool,
    failure_tail: Option<String>,
}

async fn handle_step(
    State(st): State<LoopEngineState>,
    Json(req): Json<StepReq>,
) -> impl IntoResponse {
    let mut guard = st.sessions.lock().expect("mutex");
    let Some(sess) = guard.get_mut(&req.session_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "session not found" })),
        );
    };
    let stage = sess.step_iteration(
        req.tokens_used,
        req.usd_cents,
        req.checker_passed,
        req.failure_tail,
    );
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "stage": stage, "session": sess })),
    )
}

async fn handle_state(
    State(st): State<LoopEngineState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let guard = st.sessions.lock().expect("mutex");
    let Some(sess) = guard.get(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "session not found" })),
        );
    };
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "state_markdown": sess.state.to_state_markdown(),
            "audit": sess.audit(),
            "session": sess
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_state_starts_empty() {
        let st = LoopEngineState::default();
        assert!(st.sessions.lock().unwrap().is_empty());
    }
}
