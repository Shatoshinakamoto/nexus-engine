// =============================================================================
// File: crates/nexus-runtime/src/batch637_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch637:
//   - POST /v1/nexus/square-gate/evaluate    (4-Corner Square Gate)
//   - POST /v1/nexus/engine/conformance      (ALR-4 Engine Protocol v1)
//   - POST /v1/nexus/approval-surface/audit  (NTI-69 raw-action-first auditor)
//   - POST /v1/nexus/diff-explain/outline    (NTI-53/108 dependency outline)
//   - POST /v1/nexus/wait-dag/select          (WAIT-03/04 sibling selector)
//   - POST /v1/nexus/external-models/audit    (NFL-3/7 CWE-22/59/918 audit)
//   - POST /v1/nexus/conversion-fidelity/evaluate (UNX-QA-12 fidelity gate)
//   - POST /v1/nexus/wait-dag/plan            (WAIT-03..06/RTM-15/SWP-17 planner)
//   - POST /v1/nexus/wait-dag/validate-state  (nexus.wait_state.v1 validator)
//   - GET  /v1/nexus/engine/info              (ALR-1 Engine Protocol v1 info)
//   - POST /v1/nexus/engine/benchmark-tag     (ALR-8 native/alternative tagger)
//   - POST /v1/nexus/gemini/translate         (NTI-99 Gemini/OpenAI translator)
//   - POST /v1/nexus/openrouter/validate-catalog (NTI-125 catalog validator)
//   - POST /v1/nexus/safety/broad-screen-eval (NTI-150/154 broad screen helper)
//   - POST /v1/nexus/frontmatter/ground-signers (NTI-151 signer grounding)
// Security: CWE-20, CWE-22, CWE-59, CWE-306, CWE-400, CWE-918;
//           NIST SP 800-53 AC-3/AC-6/SI-10.
// =============================================================================

//! Management-gated HTTP routes for `batch637` and `batch638`.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;

use crate::approval_surface_audit::{audit_approval_surface, ApprovalSurfaceInput};
use crate::diff_explain_outline::{build_diff_explain_outline, SymbolNode};
use crate::engine_conformance::{validate_engine_conformance, EngineProtocolV1Spec};
use crate::engine_info_and_catalog::{
    build_native_engine_info, gemini_to_openai_request, openai_to_gemini_response,
    tag_benchmark_matrix_entry, validate_openrouter_catalog, BenchmarkMatrixInput,
    GeminiTranslateRequest, OpenRouterCatalogEntry,
};
use crate::external_model_audit::{
    audit_external_model_candidate_text, evaluate_conversion_fidelity, ComponentFidelityInput,
    ExternalModelAuditRequest,
};
use crate::frontmatter_and_screen_helpers::{
    evaluate_text_safety_screen, ground_invoice_memo_signers, ScreenEvaluationRequest,
    SignerGroundingRequest,
};
use crate::square_gate::{evaluate_square_gate, SquareGateInput};
use crate::wait_dag_scheduler::{
    plan_parallel_wait_workflow, select_next_sibling_branch, validate_wait_state_envelope,
    WaitBranch, WaitStateEnvelopeV1, WorkflowPlanRequest,
};

/// Hard `16 KiB` body cap for `batch637` JSON endpoints (`CWE-400`).
pub const MAX_BATCH637_BODY_BYTES: usize = 16 * 1024;

fn parse_bounded_json<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    if body.len() > MAX_BATCH637_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "ok": false,
                "error": format!("request body exceeds {} B cap", MAX_BATCH637_BODY_BYTES),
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

/// `POST /v1/nexus/square-gate/evaluate`
pub async fn handle_square_gate_evaluate(body: Bytes) -> Response {
    let req: SquareGateInput = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let report = evaluate_square_gate(&req);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "report": report })),
    )
        .into_response()
}

/// `POST /v1/nexus/engine/conformance`
pub async fn handle_engine_conformance(body: Bytes) -> Response {
    let req: EngineProtocolV1Spec = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let report = validate_engine_conformance(&req);
    let status = if report.conformant {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        Json(json!({ "ok": report.conformant, "report": report })),
    )
        .into_response()
}

/// `POST /v1/nexus/approval-surface/audit`
pub async fn handle_approval_surface_audit(body: Bytes) -> Response {
    let req: ApprovalSurfaceInput = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = audit_approval_surface(&req);
    let status = if audit.safe {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(json!({ "ok": audit.safe, "audit": audit }))).into_response()
}

#[derive(Debug, Deserialize)]
pub struct DiffExplainOutlineRequest {
    pub symbols: Vec<SymbolNode>,
}

/// `POST /v1/nexus/diff-explain/outline`
pub async fn handle_diff_explain_outline(body: Bytes) -> Response {
    let req: DiffExplainOutlineRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match build_diff_explain_outline(&req.symbols) {
        Ok(outline) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "outline": outline })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct WaitDagSelectRequest {
    pub branches: Vec<WaitBranch>,
}

/// `POST /v1/nexus/wait-dag/select`
pub async fn handle_wait_dag_select(body: Bytes) -> Response {
    let req: WaitDagSelectRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match select_next_sibling_branch(&req.branches) {
        Ok(decision) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "decision": decision })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/external-models/audit` (`NFL-3`, `NFL-7`, `CWE-22`/`CWE-59`/`CWE-918`)
pub async fn handle_external_model_audit(body: Bytes) -> Response {
    let req: ExternalModelAuditRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let audit = audit_external_model_candidate_text(&req.roots, &req.candidate);
    let status = if audit.accepted {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        Json(json!({ "ok": audit.accepted, "audit": audit })),
    )
        .into_response()
}

/// `POST /v1/nexus/conversion-fidelity/evaluate` (`UNX-QA-12`)
pub async fn handle_conversion_fidelity_evaluate(body: Bytes) -> Response {
    let req: ComponentFidelityInput = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match evaluate_conversion_fidelity(&req) {
        Ok(report) => {
            let status = if report.can_commit {
                StatusCode::OK
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (
                status,
                Json(json!({ "ok": report.can_commit, "report": report })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/wait-dag/plan` (`WAIT-03..06`, `RTM-15`, `SWP-17`)
pub async fn handle_wait_dag_plan(body: Bytes) -> Response {
    let req: WorkflowPlanRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    match plan_parallel_wait_workflow(&req, now_ms) {
        Ok(plan) => (StatusCode::OK, Json(json!({ "ok": true, "plan": plan }))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/wait-dag/validate-state` (`nexus.wait_state.v1` interop)
pub async fn handle_wait_dag_validate_state(body: Bytes) -> Response {
    let env: WaitStateEnvelopeV1 = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match validate_wait_state_envelope(&env) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "schema": env.schema })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/engine/info` (`ALR-1` Engine Protocol v1 descriptor)
pub async fn handle_engine_info() -> Response {
    (StatusCode::OK, Json(build_native_engine_info())).into_response()
}

/// `POST /v1/nexus/engine/benchmark-tag` (`ALR-8` `"native"` vs `"alternative"`)
pub async fn handle_benchmark_matrix_tag(body: Bytes) -> Response {
    let req: BenchmarkMatrixInput = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match tag_benchmark_matrix_entry(&req) {
        Ok(entry) => (StatusCode::OK, Json(json!({ "ok": true, "entry": entry }))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/gemini/translate` (`NTI-99`)
pub async fn handle_gemini_translate(body: Bytes) -> Response {
    let req: GeminiTranslateRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let openai_request = match gemini_to_openai_request(&req.model_action, &req.request) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            )
                .into_response();
        }
    };
    let gemini_response = req
        .sample_openai_response
        .as_ref()
        .map(openai_to_gemini_response);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "openai_request": openai_request,
            "gemini_response": gemini_response,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRouterValidateCatalogRequest {
    pub entries: Vec<OpenRouterCatalogEntry>,
}

/// `POST /v1/nexus/openrouter/validate-catalog` (`NTI-125`)
pub async fn handle_openrouter_validate_catalog(body: Bytes) -> Response {
    let req: OpenRouterValidateCatalogRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let report = validate_openrouter_catalog(&req.entries);
    let status = if report.valid {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        Json(json!({ "ok": report.valid, "report": report })),
    )
        .into_response()
}

/// `POST /v1/nexus/safety/broad-screen-eval` (`NTI-150`, `NTI-154`)
pub async fn handle_broad_screen_eval(body: Bytes) -> Response {
    let req: ScreenEvaluationRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match evaluate_text_safety_screen(&req) {
        Ok(report) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "report": report })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/frontmatter/ground-signers` (`NTI-151`)
pub async fn handle_frontmatter_ground_signers(body: Bytes) -> Response {
    let req: SignerGroundingRequest = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match ground_invoice_memo_signers(&req) {
        Ok(report) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "report": report })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn square_gate_route_returns_ok() {
        let payload = br#"{
            "feature_id": "f1",
            "speed_ratio": 1.1,
            "accuracy_delta": 0.0,
            "usage_viable": true,
            "free_os_ram_bytes": 4294967296,
            "kv_buckets": {
                "weights_bytes": 1000,
                "ssm_linear_state_bytes": 0,
                "hot_decode_kv_bytes": 1000,
                "cold_ssd_bytes": 0
            },
            "stock_flow_sustainable": true,
            "opt_in_switchable": false,
            "paired_ci_passed": true,
            "requires_external_sidecar": false
        }"#;
        let resp = handle_square_gate_evaluate(Bytes::from_static(payload)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn wait_dag_route_rejects_over_900s() {
        let payload = br#"{"branches":[{"branch_id":"b1","state":"waiting","priority":1,"timer_remaining_secs":901,"interrupts_foreground":false}]}"#;
        let resp = handle_wait_dag_select(Bytes::from_static(payload)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn batch638_routes_enforce_bounds_and_policies() {
        let bad_ext =
            br#"{"roots":["A:\\Models"],"candidate":"\\\\?\\C:\\Windows\\System32\\cmd.exe"}"#;
        assert_eq!(
            handle_external_model_audit(Bytes::from_static(bad_ext))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        let ok_ext = br#"{"roots":["A:\\Models"],"candidate":"pub/repo/model.gguf"}"#;
        assert_eq!(
            handle_external_model_audit(Bytes::from_static(ok_ext))
                .await
                .status(),
            StatusCode::OK
        );

        assert_eq!(handle_engine_info().await.status(), StatusCode::OK);

        let bad_fid = br#"{"component_kind":"lm_head","task_metric_name":"acc","task_score":0.5,"min_threshold":0.9,"weight_cosine_diagnostic":0.99}"#;
        assert_eq!(
            handle_conversion_fidelity_evaluate(Bytes::from_static(bad_fid))
                .await
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let oversized = vec![b' '; MAX_BATCH637_BODY_BYTES + 1];
        assert_eq!(
            handle_external_model_audit(Bytes::from(oversized))
                .await
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
