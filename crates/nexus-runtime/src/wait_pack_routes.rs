// =============================================================================
// File: crates/nexus-runtime/src/wait_pack_routes.rs
// Purpose: Live management-token-gated Axum HTTP routes exposing:
//   - U40 (`WAIT-01..05`): non-interrupting parallel WaitBoard timers with
//     optional atomic persistence next to `state_file`.
//   - U42 (`PACK-02/03`): declarative 10-domain starter packs + compiled-in
//     verified Hugging Face model metadata catalog (`starter-pack-models-v1`).
//   - U42 (`PACK-04`): `SPEC2PROJ` Markdown-only DAG extraction & verifier.
// Routes (gated by `MANAGEMENT_READ_EXACT` / `MANAGEMENT_READ_PREFIXES` / `MANAGEMENT_PREFIXES`):
//   - GET    /v1/nexus/waits?session_id=...
//   - POST   /v1/nexus/waits
//   - DELETE /v1/nexus/waits/:id?session_id=...
//   - POST   /v1/nexus/waits/event
//   - POST   /v1/nexus/waits/ready
//   - GET    /v1/nexus/packs[?hw=...&vram_mb=...&headroom_pct=...]
//   - POST   /v1/nexus/spec2proj/plan
// Security controls (CWE-20, CWE-22, CWE-203, CWE-306, CWE-400, CWE-639):
//   - Management token + local origin enforced by `server.rs`.
//   - `deny_unknown_fields`, bounded Markdown payload (`MAX_SPEC_BYTES = 262_144`),
//     strict `session_id` isolation returning `404` uniformly on cross-session lookups.
//   - Zero network egress and zero silent weight downloads (`CCR-2`).
// Dependencies: `wait_board`, `domain_packs`, `spec_to_project`, `server::RuntimeAppState`,
//               `axum`, `serde`, `serde_json`.
// =============================================================================

//! Live management-gated HTTP routes for `wait_board`, `domain_packs`, and `spec_to_project`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::domain_packs::{
    default_domain_packs, fits_memory_budget, starter_pack_models, HardwareProfile,
};
use crate::dynamic_pack_loader::{validate_custom_pack_json, DynamicPackError};
use crate::server::RuntimeAppState;
use crate::spec_to_project::{
    build_scaffold_manifest, extract_markdown_spec_tasks, validate_spec_dag,
};
use crate::wait_board::{WaitError, WaitGatedTask, WaitRequest};
use crate::wait_board_mcp::{dispatch_wait_mcp_tool, wait_board_mcp_tools, WaitMcpDispatchError};
use crate::wait_dag_mcp::{dispatch_wait_dag_mcp_tool_for_session_persisted, wait_dag_mcp_tools};

const MAX_SPEC_BYTES: usize = 262_144;
const MAX_READY_TASKS: usize = 256;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn wait_board_persist_path(state: &RuntimeAppState) -> Option<std::path::PathBuf> {
    state
        .state_file
        .as_ref()
        .and_then(|p| p.parent())
        .map(|dir| dir.join("wait-board.json"))
}

fn wait_dag_persist_path(state: &RuntimeAppState) -> Option<std::path::PathBuf> {
    state
        .state_file
        .as_ref()
        .and_then(|p| p.parent())
        .map(|dir| dir.join("wait-dag-sessions.json"))
}

fn wait_error_response(err: WaitError) -> Response {
    let status = match err {
        WaitError::NotFound => StatusCode::NOT_FOUND,
        WaitError::TooManyActive { .. } | WaitError::BudgetExceeded { .. } => {
            StatusCode::TOO_MANY_REQUESTS
        }
        WaitError::Persistence(_) => StatusCode::INTERNAL_SERVER_ERROR,
        WaitError::InvalidId
        | WaitError::InvalidLabel
        | WaitError::InvalidDuration
        | WaitError::TooManyEvents => StatusCode::BAD_REQUEST,
    };
    (
        status,
        Json(json!({ "ok": false, "error": err.to_string() })),
    )
        .into_response()
}

/// Query string for `GET /v1/nexus/waits` and `DELETE /v1/nexus/waits/:id`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionQuery {
    pub session_id: String,
}

/// `GET /v1/nexus/waits?session_id=...`: lists timers owned by `session_id`.
pub async fn handle_waits_list(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<SessionQuery>,
) -> Response {
    let ts = now_ms();
    let Ok(mut board) = state.wait_board.lock() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "wait board lock poisoned" })),
        )
            .into_response();
    };
    let waits = board.list(&q.session_id, ts);
    Json(json!({ "ok": true, "now_ms": ts, "count": waits.len(), "waits": waits })).into_response()
}

/// Body for `POST /v1/nexus/waits`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterWaitBody {
    pub session_id: String,
    pub label: String,
    pub duration_secs: u64,
    #[serde(default)]
    pub wake_on: Vec<String>,
}

/// `POST /v1/nexus/waits`: registers a bounded parallel wait timer (`1..=900 s`).
pub async fn handle_waits_register(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<RegisterWaitBody>,
) -> Response {
    let ts = now_ms();
    let req = WaitRequest {
        label: body.label,
        duration_secs: body.duration_secs,
        wake_on: body.wake_on,
    };
    let (snap, persist_err) = {
        let Ok(mut board) = state.wait_board.lock() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "wait board lock poisoned" })),
            )
                .into_response();
        };
        let (snap, _notify) = match board.register(&body.session_id, &req, ts) {
            Ok(pair) => pair,
            Err(err) => return wait_error_response(err),
        };
        let p_err = wait_board_persist_path(&state)
            .and_then(|p| board.save_to_file(&p).err().map(|e| e.to_string()));
        (snap, p_err)
    };
    (
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "now_ms": ts,
            "wait": snap,
            "persist_warning": persist_err,
        })),
    )
        .into_response()
}

/// `DELETE /v1/nexus/waits/:id?session_id=...`: cancels a session-owned timer (`CWE-639`).
pub async fn handle_waits_cancel(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Query(q): Query<SessionQuery>,
) -> Response {
    let ts = now_ms();
    let (snap, persist_err) = {
        let Ok(mut board) = state.wait_board.lock() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "wait board lock poisoned" })),
            )
                .into_response();
        };
        let snap = match board.cancel(&q.session_id, &id, ts) {
            Ok(s) => s,
            Err(err) => return wait_error_response(err),
        };
        let p_err = wait_board_persist_path(&state)
            .and_then(|p| board.save_to_file(&p).err().map(|e| e.to_string()));
        (snap, p_err)
    };
    Json(json!({ "ok": true, "now_ms": ts, "wait": snap, "persist_warning": persist_err }))
        .into_response()
}

/// Body for `POST /v1/nexus/waits/event`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitEventBody {
    pub session_id: String,
    pub event_id: String,
}

/// `POST /v1/nexus/waits/event`: wakes timers subscribed to `event_id` within `session_id`.
pub async fn handle_waits_event(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<WaitEventBody>,
) -> Response {
    let ts = now_ms();
    let (woken, persist_err) = {
        let Ok(mut board) = state.wait_board.lock() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "wait board lock poisoned" })),
            )
                .into_response();
        };
        let woken = match board.resolve_event(&body.session_id, &body.event_id, ts) {
            Ok(list) => list,
            Err(err) => return wait_error_response(err),
        };
        let p_err = (!woken.is_empty()).then_some(()).and_then(|_| {
            wait_board_persist_path(&state)
                .and_then(|p| board.save_to_file(&p).err().map(|e| e.to_string()))
        });
        (woken, p_err)
    };
    Json(json!({
        "ok": true,
        "now_ms": ts,
        "woken_count": woken.len(),
        "woken": woken,
        "persist_warning": persist_err,
    }))
    .into_response()
}

/// One task entry in `POST /v1/nexus/waits/ready`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyTaskInput {
    pub id: String,
    #[serde(default)]
    pub blocked_by: Vec<String>,
}

/// Body for `POST /v1/nexus/waits/ready`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyTasksBody {
    pub session_id: String,
    pub tasks: Vec<ReadyTaskInput>,
}

/// `POST /v1/nexus/waits/ready`: returns tasks whose blocker wait IDs have resolved.
pub async fn handle_waits_ready(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<ReadyTasksBody>,
) -> Response {
    if body.tasks.len() > MAX_READY_TASKS {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "too many tasks (max 256)" })),
        )
            .into_response();
    }
    let ts = now_ms();
    let tasks: Vec<WaitGatedTask> = body
        .tasks
        .into_iter()
        .map(|t| WaitGatedTask {
            id: t.id,
            blocked_by: t.blocked_by,
        })
        .collect();
    let Ok(mut board) = state.wait_board.lock() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "wait board lock poisoned" })),
        )
            .into_response();
    };
    let ready: Vec<String> = board
        .ready_tasks(&body.session_id, &tasks, ts)
        .into_iter()
        .map(|t| t.id)
        .collect();
    Json(json!({ "ok": true, "now_ms": ts, "ready_ids": ready })).into_response()
}

/// Optional query parameters for `GET /v1/nexus/packs`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacksQuery {
    #[serde(default)]
    pub hw: Option<HardwareProfile>,
    #[serde(default)]
    pub vram_mb: Option<u64>,
    #[serde(default)]
    pub headroom_pct: Option<u64>,
}

/// `GET /v1/nexus/packs`: returns the 10 declarative domain starter packs and verified model catalog.
pub async fn handle_packs(Query(q): Query<PacksQuery>) -> Response {
    let cat = match starter_pack_models() {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    let headroom = q.headroom_pct.unwrap_or(15);
    if headroom > 50 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "headroom_pct must be 0..=50" })),
        )
            .into_response();
    }
    let packs_json: Vec<serde_json::Value> = default_domain_packs()
        .iter()
        .filter(|p| q.hw.is_none_or(|hw| p.supported_hardware.contains(&hw)))
        .map(|p| {
            let models: Vec<serde_json::Value> = cat
                .models
                .iter()
                .filter(|m| m.recommended_packs.iter().any(|pid| pid == p.id))
                .map(|m| {
                    let fits = q
                        .vram_mb
                        .map(|avail| fits_memory_budget(m.est_memory_mb_hint, avail, headroom));
                    json!({
                        "id": m.id,
                        "hf_commit_sha": m.hf_commit_sha,
                        "license": m.license,
                        "gated": m.gated,
                        "pipeline_tag": m.pipeline_tag,
                        "role_slot": m.role_slot,
                        "est_memory_mb_hint": m.est_memory_mb_hint,
                        "fits_budget": fits,
                        "measured_in_history_test": m.measured_in_history_test,
                        "history_test_bench_id": m.history_test_bench_id,
                        "history_test_note": m.history_test_note,
                    })
                })
                .collect();
            json!({
                "id": p.id,
                "title": p.title,
                "default_enabled": p.default_enabled,
                "silent_download_allowed": p.silent_download_allowed,
                "requires_draft_banner": p.requires_draft_banner,
                "opt_in_mcp_ids": p.opt_in_mcp_ids,
                "model_role_slots": p.model_role_slots,
                "supported_hardware": p.supported_hardware,
                "recommended_models": models,
            })
        })
        .collect();
    Json(json!({
        "ok": true,
        "schema": cat.schema,
        "catalog_updated": cat.updated,
        "silent_download_allowed": false,
        "count": packs_json.len(),
        "model_catalog_count": cat.count,
        "packs": packs_json,
    }))
    .into_response()
}

/// Body for `POST /v1/nexus/spec2proj/plan`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecPlanRequest {
    pub markdown: String,
}

/// `POST /v1/nexus/spec2proj/plan`: parses Markdown tasks and validates DAG + file ownership (`PACK-04`).
pub async fn handle_spec2proj_plan(Json(req): Json<SpecPlanRequest>) -> Response {
    if req.markdown.len() > MAX_SPEC_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "markdown exceeds 256 KiB cap" })),
        )
            .into_response();
    }
    let tasks = extract_markdown_spec_tasks(&req.markdown);
    match validate_spec_dag(&tasks) {
        Ok(order) => Json(json!({
            "ok": true,
            "task_count": tasks.len(),
            "order": order,
            "tasks": tasks,
        }))
        .into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string(), "task_count": tasks.len() })),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/waits/mcp-tools`: advertises all 8 native MCP tool schemas (5 `WaitBoard` + 3 `WaitDAG` v2).
pub async fn handle_waits_mcp_tools() -> Response {
    let mut tools: Vec<serde_json::Value> = wait_board_mcp_tools()
        .into_iter()
        .filter_map(|t| serde_json::to_value(t).ok())
        .collect();
    tools.extend(
        wait_dag_mcp_tools()
            .into_iter()
            .filter_map(|t| serde_json::to_value(t).ok()),
    );
    Json(json!({
        "ok": true,
        "count": tools.len(),
        "tools": tools,
    }))
    .into_response()
}

/// Body for `POST /v1/nexus/waits/mcp-call`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitMcpCallBody {
    pub session_id: String,
    pub tool: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
}

/// `POST /v1/nexus/waits/mcp-call`: dispatches a session-bound `nexus_wait_*` or `nexus_wait_dag_*` MCP tool call (`CWE-639`).
pub async fn handle_waits_mcp_call(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<WaitMcpCallBody>,
) -> Response {
    let ts = now_ms();
    let args = if body.arguments.is_null() {
        json!({})
    } else {
        body.arguments
    };
    if body.tool.starts_with("nexus_wait_dag_") {
        let persist_path = wait_dag_persist_path(&state);
        return match dispatch_wait_dag_mcp_tool_for_session_persisted(
            &body.session_id,
            &body.tool,
            args,
            persist_path.as_deref(),
        ) {
            Ok(val) => Json(val).into_response(),
            Err(err) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            )
                .into_response(),
        };
    }
    let (res, persist_err) = {
        let Ok(mut board) = state.wait_board.lock() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "wait board lock poisoned" })),
            )
                .into_response();
        };
        match dispatch_wait_mcp_tool(&mut board, &body.session_id, &body.tool, args, ts) {
            Ok((val, dirty)) => {
                let p_err = dirty.then_some(()).and_then(|_| {
                    wait_board_persist_path(&state)
                        .and_then(|p| board.save_to_file(&p).err().map(|e| e.to_string()))
                });
                (Ok(val), p_err)
            }
            Err(err) => (Err(err), None),
        }
    };
    match res {
        Ok(mut val) => {
            if let (Some(obj), Some(warn)) = (val.as_object_mut(), persist_err) {
                obj.insert("persist_warning".to_string(), json!(warn));
            }
            Json(val).into_response()
        }
        Err(WaitMcpDispatchError::Wait(err)) => wait_error_response(err),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/spec2proj/scaffold`: builds a dry-run path-jailed workspace scaffold manifest.
pub async fn handle_spec2proj_scaffold(Json(req): Json<SpecPlanRequest>) -> Response {
    if req.markdown.len() > MAX_SPEC_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "markdown exceeds 256 KiB cap" })),
        )
            .into_response();
    }
    let tasks = extract_markdown_spec_tasks(&req.markdown);
    match build_scaffold_manifest(&tasks) {
        Ok(manifest) => Json(json!({ "ok": true, "manifest": manifest })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string(), "task_count": tasks.len() })),
        )
            .into_response(),
    }
}

/// Body for `POST /v1/nexus/packs/validate-custom`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPackValidateBody {
    pub json: String,
}

/// `POST /v1/nexus/packs/validate-custom`: validates a user-supplied dynamic pack manifest JSON.
pub async fn handle_packs_validate_custom(Json(body): Json<CustomPackValidateBody>) -> Response {
    match validate_custom_pack_json(&body.json) {
        Ok(manifest) => Json(json!({
            "ok": true,
            "schema": manifest.schema,
            "count": manifest.packs.len(),
            "packs": manifest.packs,
        }))
        .into_response(),
        Err(DynamicPackError::PayloadTooLarge) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "custom pack JSON exceeds 256 KiB cap" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packs_and_spec2proj_handlers_return_verified_data() {
        let res = handle_packs(Query(PacksQuery {
            hw: Some(HardwareProfile::NvidiaCuda),
            vram_mb: Some(12_000),
            headroom_pct: Some(15),
        }))
        .await;
        assert_eq!(res.status(), StatusCode::OK);

        let bad_headroom = handle_packs(Query(PacksQuery {
            hw: None,
            vram_mb: Some(12_000),
            headroom_pct: Some(60),
        }))
        .await;
        assert_eq!(bad_headroom.status(), StatusCode::BAD_REQUEST);

        let ok_plan = handle_spec2proj_plan(Json(SpecPlanRequest {
            markdown: "- [ ] core | deps: none | files: src/lib.rs\n- [ ] cli | deps: core | files: src/main.rs\n".into(),
        }))
        .await;
        assert_eq!(ok_plan.status(), StatusCode::OK);

        let bad_plan = handle_spec2proj_plan(Json(SpecPlanRequest {
            markdown: "- [ ] a | deps: b | files: x.rs\n- [ ] b | deps: a | files: y.rs\n".into(),
        }))
        .await;
        assert_eq!(bad_plan.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let big_plan = handle_spec2proj_plan(Json(SpecPlanRequest {
            markdown: "x".repeat(MAX_SPEC_BYTES + 1),
        }))
        .await;
        assert_eq!(big_plan.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn waits_mcp_tools_exposes_all_8_wait_and_wait_dag_tools() {
        let resp = handle_waits_mcp_tools().await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["count"], 8);
        let names: Vec<&str> = v["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"nexus_wait_register"));
        assert!(names.contains(&"nexus_wait_dag_plan"));
        assert!(names.contains(&"nexus_wait_dag_step"));
        assert!(names.contains(&"nexus_wait_dag_wake"));
    }
}
