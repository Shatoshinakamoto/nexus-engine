// =============================================================================
// File: crates/nexus-proxy/src/routes/decepticon.rs
// Purpose: Opt-in full-stack HTTP surface for native Rust Decepticon-parity
//          (`mcp_nx::decepticon`), mounted under `/v1/nexus/decepticon` when
//          `NEXUS_DECEPTICON=1`:
//            GET  /v1/nexus/decepticon/catalog             list Kali & audit tools
//            POST /v1/nexus/decepticon/plan                build OperationPlan
//            POST /v1/nexus/decepticon/session/start       start authorized session + run passive phase
//            POST /v1/nexus/decepticon/session/approve     approve & run one active step with HumanApproval
//            GET  /v1/nexus/decepticon/session/:id/report  stop workloads & render audit-anchored report
//
// Security controls:
//   - NIST CM-7 / AC-3: off unless NEXUS_DECEPTICON=1; same management gate as /v1/nexus/db
//     and /v1/nexus/artex (foreign Origin -> 403; NEXUS_MANAGEMENT_TOKEN -> 401 constant time).
//   - OWASP LLM08: active steps are NEVER auto-executed; HumanApproval (`decision_id`) is required.
//   - CWE-22 / CWE-400: workspace_root rejects `..` traversal; body cap 256 KiB; at most 32 live sessions.
// =============================================================================

use crate::mcp_nx::decepticon::{
    build_operation_plan, DecepticonSession, LocalAuditExecutor, OperationPhase,
};
use crate::mcp_nx::engagement::{HumanApproval, StepResult};
use crate::mcp_nx::guardrail::{BudgetCfg, Level, SafetyProfile};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_codescan::pentest_catalog::KALI_PENTEST_CATALOG;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DECEPTICON_MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_SESSIONS: usize = 32;

pub fn decepticon_enabled() -> bool {
    matches!(
        std::env::var("NEXUS_DECEPTICON").as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

#[derive(Clone, Default)]
pub struct DecepticonState {
    sessions: Arc<Mutex<HashMap<String, DecepticonSession<LocalAuditExecutor>>>>,
    seq: Arc<Mutex<u64>>,
}

pub fn router() -> Router {
    Router::new()
        .route("/catalog", get(handle_catalog))
        .route("/plan", post(handle_plan))
        .route("/auto-scan", post(handle_auto_scan))
        .route("/session/start", post(handle_start))
        .route("/session/approve", post(handle_approve))
        .route("/session/:id/report", get(handle_report))
        .layer(DefaultBodyLimit::max(DECEPTICON_MAX_BODY_BYTES))
        .layer(middleware::from_fn(decepticon_guard))
        .with_state(DecepticonState::default())
}

pub fn off_router(why: String) -> Router {
    Router::new().fallback(move || {
        let why = why.clone();
        async move {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": why, "code": "decepticon_off"})),
            )
        }
    })
}

fn token_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn is_localhost_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or("");
    let host = rest.split(['/', ':', '?']).next().unwrap_or("");
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        || lower.starts_with("tauri://")
        || lower == "null"
}

async fn decepticon_guard(req: Request, next: Next) -> Response {
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if !is_localhost_origin(origin) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "foreign origin refused", "code": "forbidden_origin"})),
            )
                .into_response();
        }
    }
    if let Ok(expected) = std::env::var("NEXUS_MANAGEMENT_TOKEN") {
        if !expected.is_empty() {
            let sent = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .unwrap_or("");
            if !token_eq(sent.as_bytes(), expected.as_bytes()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "management token required", "code": "unauthorized"})),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn handle_catalog() -> impl IntoResponse {
    Json(json!({ "ok": true, "tools": KALI_PENTEST_CATALOG }))
}

#[derive(Deserialize)]
struct PlanReq {
    goal: String,
    #[serde(default = "default_target")]
    target_scope: String,
    #[serde(default)]
    languages: Vec<String>,
    #[serde(default)]
    architectures: Vec<String>,
    #[serde(default)]
    allow_active: bool,
}

fn default_target() -> String {
    "localhost".into()
}

async fn handle_plan(Json(req): Json<PlanReq>) -> impl IntoResponse {
    let langs: Vec<&str> = req.languages.iter().map(String::as_str).collect();
    let archs: Vec<&str> = req.architectures.iter().map(String::as_str).collect();
    let plan = build_operation_plan(
        &req.goal,
        &req.target_scope,
        &langs,
        &archs,
        req.allow_active,
    );
    Json(json!({ "ok": true, "plan": plan }))
}

#[derive(Deserialize)]
struct AutoScanReq {
    workspace_root: Option<String>,
    #[serde(default = "default_target")]
    target_scope: String,
    #[serde(default)]
    allow_active: bool,
}

async fn handle_auto_scan(Json(req): Json<AutoScanReq>) -> impl IntoResponse {
    let ws = match valid_workspace(req.workspace_root.as_deref()) {
        Ok(p) => p,
        Err(why) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": why})),
            )
                .into_response();
        }
    };
    let (languages, architectures) = nexus_codescan::pentest_catalog::detect_project_signals(&ws);
    let langs: Vec<&str> = languages.iter().map(String::as_str).collect();
    let archs: Vec<&str> = architectures.iter().map(String::as_str).collect();
    let plan = build_operation_plan(
        "Autonomous build-time security audit",
        &req.target_scope,
        &langs,
        &archs,
        req.allow_active,
    );
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "detected_languages": languages,
            "detected_architectures": architectures,
            "plan": plan,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct StartReq {
    #[serde(default = "default_name")]
    name: String,
    goal: String,
    authorization: String,
    #[serde(default = "default_target")]
    target_scope: String,
    #[serde(default)]
    languages: Vec<String>,
    #[serde(default)]
    architectures: Vec<String>,
    #[serde(default)]
    allow_active: bool,
    #[serde(default)]
    allow_exec: bool,
    workspace_root: Option<String>,
    /// DCP-5: optional Rules-of-Engagement digest the operator pins this
    /// engagement to (64 lowercase hex chars). Recorded in the report/audit.
    #[serde(default)]
    roe_sha256: Option<String>,
}

fn default_name() -> String {
    "decepticon-audit".into()
}

fn valid_workspace(raw: Option<&str>) -> Result<PathBuf, &'static str> {
    match raw {
        None => std::env::current_dir().map_err(|_| "cwd unavailable"),
        Some(s) if s.trim().is_empty() => std::env::current_dir().map_err(|_| "cwd unavailable"),
        Some(s) => {
            if s.contains("..") || s.contains('\0') {
                return Err("workspace_root must not contain '..' or NUL");
            }
            let p = PathBuf::from(s.trim());
            if !p.is_absolute() || !p.is_dir() {
                return Err("workspace_root must be an existing absolute directory");
            }
            Ok(p)
        }
    }
}

fn step_result_json(r: &StepResult) -> serde_json::Value {
    match r {
        StepResult::Executed {
            audit_seq,
            performed,
        } => {
            json!({"status": "executed", "audit_seq": audit_seq, "performed": performed})
        }
        StepResult::NeedsApproval => json!({"status": "needs_approval"}),
        StepResult::Refused { reason } => json!({"status": "refused", "reason": reason}),
        StepResult::Limit { reason } => json!({"status": "limit", "reason": reason}),
    }
}

async fn handle_start(
    State(state): State<DecepticonState>,
    Json(req): Json<StartReq>,
) -> impl IntoResponse {
    let ws = match valid_workspace(req.workspace_root.as_deref()) {
        Ok(p) => p,
        Err(why) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": why})),
            )
                .into_response();
        }
    };
    let mut profile = SafetyProfile::locked_down();
    if let Err(e) = profile.scope.allow_host(&req.target_scope) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": format!("invalid target_scope: {e}")})),
        )
            .into_response();
    }
    profile.budget = BudgetCfg {
        max_turns: 64,
        max_tokens: 200_000,
        max_side_effects: 32,
    };
    profile.approval_at = Level::Destructive;

    let langs: Vec<&str> = req.languages.iter().map(String::as_str).collect();
    let archs: Vec<&str> = req.architectures.iter().map(String::as_str).collect();
    let plan = build_operation_plan(
        &req.goal,
        &req.target_scope,
        &langs,
        &archs,
        req.allow_active,
    );
    let exec = LocalAuditExecutor {
        workspace_root: ws,
        target_host: req.target_scope.clone(),
        authorization: req.authorization.clone(),
        allow_exec: req.allow_exec,
    };
    let mut session =
        match DecepticonSession::start(&req.name, &req.authorization, profile, plan, exec) {
            Ok(s) => s,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": e.to_string()})),
                )
                    .into_response();
            }
        };
    if let Some(roe) = req.roe_sha256.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Err(e) = session.set_roe_sha256(roe) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
                .into_response();
        }
    }
    // Scanners can run for minutes: keep them off the threads that serve other requests (CWE-400).
    let ran = tokio::task::spawn_blocking(move || {
        let r = session
            .run_passive_phase(now_ms())
            .map_err(|e| e.to_string());
        (session, r)
    })
    .await;
    let (session, passive_results) = match ran {
        Ok((s, Ok(r))) => (s, r),
        Ok((_, Err(e))) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"ok": false, "error": e})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"ok": false, "error": "the audit stopped unexpectedly"})),
            )
                .into_response();
        }
    };
    let id = {
        let mut seq = state.seq.lock().unwrap();
        *seq += 1;
        format!("dec-{}", *seq)
    };
    let resp = json!({
        "ok": true,
        "session_id": id,
        "phase": session.phase,
        "plan": session.plan,
        "passive_results": passive_results.iter().map(|(t, r)| json!({"tool_id": t, "result": step_result_json(r)})).collect::<Vec<_>>(),
        "audit_valid": session.engagement.verify_audit(),
    });
    let mut map = state.sessions.lock().unwrap();
    if map.len() >= MAX_SESSIONS {
        if let Some(oldest) = map.keys().next().cloned() {
            map.remove(&oldest);
        }
    }
    map.insert(id, session);
    (StatusCode::OK, Json(resp)).into_response()
}

#[derive(Deserialize)]
struct ApproveReq {
    session_id: String,
    step_index: usize,
    decision_id: String,
}

async fn handle_approve(
    State(state): State<DecepticonState>,
    Json(req): Json<ApproveReq>,
) -> impl IntoResponse {
    let approval = match HumanApproval::new(&req.decision_id) {
        Ok(a) => a,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
                .into_response();
        }
    };
    let sessions = state.sessions.clone();
    let ran = tokio::task::spawn_blocking(move || {
        // Out of the table while it runs, so that other sessions are not held up and one session runs one step.
        let Some(mut session) = sessions.lock().unwrap().remove(&req.session_id) else {
            return Err((
                StatusCode::NOT_FOUND,
                "session not found, or a step of it is running",
            ));
        };
        let in_range = req.step_index < session.plan.steps.len();
        let r = in_range.then(|| {
            session
                .approve_and_run_active(req.step_index, &approval, now_ms())
                .map_err(|e| e.to_string())
                .map(|res| {
                    json!({
                        "ok": true,
                        "step": session.plan.steps[req.step_index],
                        "result": step_result_json(&res),
                        "audit_valid": session.engagement.verify_audit(),
                    })
                })
        });
        sessions.lock().unwrap().insert(req.session_id, session);
        r.ok_or((StatusCode::BAD_REQUEST, "step_index out of range"))
    })
    .await;
    let r = match ran {
        Ok(Ok(r)) => r,
        Ok(Err((code, why))) => {
            return (code, Json(json!({"ok": false, "error": why}))).into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"ok": false, "error": "the step stopped unexpectedly"})),
            )
                .into_response();
        }
    };
    match r {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e})),
        )
            .into_response(),
    }
}

async fn handle_report(
    State(state): State<DecepticonState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let mut map = state.sessions.lock().unwrap();
    let Some(session) = map.get_mut(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "error": "session not found"})),
        )
            .into_response();
    };
    let markdown = session.render_markdown_report();
    let phase: OperationPhase = session.phase;
    // DCP-4: include the verifiable, hash-chained audit bundle for archival.
    let audit_bundle = session.audit_bundle_json();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "session_id": id,
            "phase": phase,
            "markdown": markdown,
            "plan": session.plan,
            "audit_valid": session.engagement.verify_audit(),
            "audit_bundle": audit_bundle,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[tokio::test]
    async fn decepticon_routes_full_lifecycle_works() {
        let app = router();
        // 1. Catalog
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/catalog")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Start authorized session (passive runs, active held)
        let start_body = json!({
            "goal": "Audit local Rust + SQL API",
            "authorization": "owner-test-auth",
            "target_scope": "localhost",
            "languages": ["rust", "sql"],
            "architectures": ["https"],
            "allow_active": true,
            "allow_exec": false
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/session/start")
                    .header("content-type", "application/json")
                    .body(Body::from(start_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let started: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(started["ok"], true);
        let sid = started["session_id"].as_str().unwrap().to_string();
        let steps = started["plan"]["steps"].as_array().unwrap();
        let active_idx = steps
            .iter()
            .position(|s| s["needs_approval"] == true)
            .expect("expected at least one gated active step");

        // 3. Approve active step
        let approve_body = json!({
            "session_id": sid,
            "step_index": active_idx,
            "decision_id": "human-card-42"
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/session/approve")
                    .header("content-type", "application/json")
                    .body(Body::from(approve_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. Fetch report
        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/session/{sid}/report"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let rep: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rep["audit_valid"], true);
        assert!(rep["markdown"]
            .as_str()
            .unwrap()
            .contains("Security Operation Report"));
    }
}
