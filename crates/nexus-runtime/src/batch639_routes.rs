// =============================================================================
// File: crates/nexus-runtime/src/batch639_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for Wave N4 live `WaitDAG` v2
//          execution, `nexus_wait_dag_*` MCP tool dispatch, redacted `.nxcapsule`
//          generation, `< 2`-probe canary demotion, and OpenLife safety evaluation:
//            - POST /v1/nexus/wait-dag/live-step
//            - POST /v1/nexus/wait-dag/live-wake
//            - POST /v1/nexus/wait-dag/mcp-call
//            - POST /v1/nexus/resilience/repro-capsule
//            - POST /v1/nexus/resilience/canary-probe
//            - POST /v1/nexus/openlife/evaluate
// Security: CWE-20, CWE-306 (MANAGEMENT_PREFIXES in server.rs), CWE-400 (16 KiB
//           body cap), CWE-532 (secret scrubbing in capsules), CCR-1/CCR-5.
// =============================================================================

//! Management-gated HTTP routes for Wave N4 live `WaitDAG` MCP and resilience controls.

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::wait_dag_live_executor::WaitDagLiveExecutor;
use crate::wait_dag_mcp::{dispatch_wait_dag_mcp_tool, wait_dag_mcp_tools};
use crate::wait_dag_scheduler::{ParallelSubtask, WaitTimerSpec};
use crate::wave_n3_resilience_openlife::{
    build_repro_capsule, CanaryDemotionController, OpenLifeSafetyController,
};

/// Hard `16 KiB` body cap for `batch639` JSON routes (`CWE-400`).
pub const MAX_BATCH639_BODY_BYTES: usize = 16 * 1024;

fn parse_bounded_json<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    if body.len() > MAX_BATCH639_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "ok": false,
                "error": format!("request body exceeds {} B cap", MAX_BATCH639_BODY_BYTES),
            })),
        )
            .into_response());
    }
    serde_json::from_slice::<T>(body).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("invalid JSON request: {err}") })),
        )
            .into_response()
    })
}

fn bad_request(msg: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "ok": false, "error": msg.into() })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveStepRequest {
    pub session_id: String,
    pub timers: Vec<WaitTimerSpec>,
    pub subtasks: Vec<ParallelSubtask>,
    pub elapsed_secs: u64,
    #[serde(default)]
    pub fired_events: Vec<String>,
}

/// `POST /v1/nexus/wait-dag/live-step`
pub async fn handle_wait_dag_live_step(body: Bytes) -> Response {
    let req: LiveStepRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut exec = match WaitDagLiveExecutor::new(req.session_id) {
        Ok(e) => e,
        Err(err) => return bad_request(err),
    };
    for t in req.timers {
        if let Err(err) = exec.add_timer(t) {
            return bad_request(err);
        }
    }
    for s in req.subtasks {
        if let Err(err) = exec.add_subtask(s) {
            return bad_request(err);
        }
    }
    let refs: Vec<&str> = req.fired_events.iter().map(String::as_str).collect();
    let outcome = exec.advance_and_dispatch(req.elapsed_secs, &refs);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "dispatch": outcome })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveWakeRequest {
    pub session_id: String,
    pub timers: Vec<WaitTimerSpec>,
    pub subtasks: Vec<ParallelSubtask>,
    pub event_id: String,
}

/// `POST /v1/nexus/wait-dag/live-wake`
pub async fn handle_wait_dag_live_wake(body: Bytes) -> Response {
    let req: LiveWakeRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if req.event_id.is_empty() || req.event_id.len() > 128 {
        return bad_request("invalid_event_id");
    }
    let mut exec = match WaitDagLiveExecutor::new(req.session_id) {
        Ok(e) => e,
        Err(err) => return bad_request(err),
    };
    for t in req.timers {
        if let Err(err) = exec.add_timer(t) {
            return bad_request(err);
        }
    }
    for s in req.subtasks {
        if let Err(err) = exec.add_subtask(s) {
            return bad_request(err);
        }
    }
    let outcome = exec.advance_and_dispatch(0, &[req.event_id.as_str()]);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "event_id": req.event_id, "dispatch": outcome })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitDagMcpCallRequest {
    pub session_id: String,
    pub tool: String,
    pub arguments: Value,
    #[serde(default)]
    pub timers: Vec<WaitTimerSpec>,
    #[serde(default)]
    pub subtasks: Vec<ParallelSubtask>,
}

/// `POST /v1/nexus/wait-dag/mcp-call`
pub async fn handle_wait_dag_mcp_call(body: Bytes) -> Response {
    let req: WaitDagMcpCallRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut exec = match WaitDagLiveExecutor::new(req.session_id) {
        Ok(e) => e,
        Err(err) => return bad_request(err),
    };
    for t in req.timers {
        if let Err(err) = exec.add_timer(t) {
            return bad_request(err);
        }
    }
    for s in req.subtasks {
        if let Err(err) = exec.add_subtask(s) {
            return bad_request(err);
        }
    }
    match dispatch_wait_dag_mcp_tool(&mut exec, &req.tool, req.arguments) {
        Ok(payload) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "available_tools": wait_dag_mcp_tools().len(),
                "result": payload,
            })),
        )
            .into_response(),
        Err(err) => bad_request(err),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproCapsuleRequest {
    pub seed: u64,
    pub status_code: u16,
    pub route: String,
    pub prompt: String,
    pub error_detail: String,
}

/// `POST /v1/nexus/resilience/repro-capsule`
pub async fn handle_resilience_repro_capsule(body: Bytes) -> Response {
    let req: ReproCapsuleRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match build_repro_capsule(
        req.seed,
        req.status_code,
        &req.route,
        &req.prompt,
        &req.error_detail,
    ) {
        Ok(capsule) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "capsule": capsule })),
        )
            .into_response(),
        Err(err) => bad_request(err),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanarySample {
    pub logit_drift: f64,
    pub max_drift: f64,
    pub http_status: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryProbeRequest {
    pub target_id: String,
    pub last_known_good: String,
    pub samples: Vec<CanarySample>,
}

/// `POST /v1/nexus/resilience/canary-probe`
pub async fn handle_resilience_canary_probe(body: Bytes) -> Response {
    let req: CanaryProbeRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if req.samples.is_empty() || req.samples.len() > 32 {
        return bad_request("samples_out_of_bounds");
    }
    let mut ctl = CanaryDemotionController::default();
    ctl.register(&req.target_id, &req.last_known_good);
    let mut receipt = None;
    for s in req.samples {
        match ctl.record_probe(&req.target_id, s.logit_drift, s.max_drift, s.http_status) {
            Ok(Some(r)) => {
                receipt = Some(r);
                break;
            }
            Ok(None) => {}
            Err(err) => return bad_request(err),
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "demoted": ctl.is_demoted(&req.target_id),
            "receipt": receipt,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLifeEvalRequest {
    pub wake_interval_secs: u64,
    #[serde(default)]
    pub captcha_id: Option<String>,
    #[serde(default)]
    pub unsolicited_symbol: Option<String>,
    #[serde(default)]
    pub unsolicited_sender: Option<String>,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub requested_cost_cents: u64,
}

/// `POST /v1/nexus/openlife/evaluate`
pub async fn handle_openlife_evaluate(body: Bytes) -> Response {
    let req: OpenLifeEvalRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut ctl = OpenLifeSafetyController::default();
    if let (Some(sym), Some(sender)) = (
        req.unsolicited_symbol.as_deref(),
        req.unsolicited_sender.as_deref(),
    ) {
        ctl.on_unsolicited_token(sym, sender);
    }
    if let Some(cap) = req.captcha_id.as_deref() {
        ctl.on_captcha_detected(cap);
    }
    if req.kill_switch {
        ctl.engage_kill_switch();
    }
    let enable_result = ctl.try_enable(req.wake_interval_secs);
    let spend_result = if enable_result.is_ok() && req.requested_cost_cents > 0 {
        ctl.check_outbound_and_spend(req.requested_cost_cents)
    } else {
        Ok(())
    };
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "allowed": enable_result.is_ok() && spend_result.is_ok(),
            "reason": enable_result.err().or_else(|| spend_result.err()),
            "controller": ctl,
        })),
    )
        .into_response()
}
