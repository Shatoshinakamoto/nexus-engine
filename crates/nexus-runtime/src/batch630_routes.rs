// =============================================================================
// File: crates/nexus-runtime/src/batch630_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch630 (OWASP LLM06
//          canary scanner, RAND SL3-SL4 MPA k-of-n export gate, off-hours
//          anomaly evaluator, anomalyco/blood capability contracts + offline
//          llms.txt + affected-test DAG, and H100/B200 GPU TEE profiles).
// Security controls (CWE-20, CWE-306, CWE-347, CWE-400, CWE-532; NIST SP 800-53
//   AC-3/SI-4/SI-10; OWASP ASVS L2 V4.1/V5.1):
//   - Authenticated via `server.rs` default management gate.
//   - `deny_unknown_fields`, bounded payloads, zero raw secret echoing.
// Dependencies: `anomaly_audit`, `dynamic_pack_loader`, `mcp_poison_canary`,
//   `mpa_export_gate`, `pack_llms_txt`, `spec_to_project`, `tee_profile`.
// =============================================================================

//! Management-gated HTTP routes for `batch630` security, `Blood`, and TEE controls.

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::anomaly_audit::{evaluate_anomaly_window, AnomalyAuditRequest};
use crate::dynamic_pack_loader::{
    validate_capability_contract, verify_manifest_signature, CapabilityContract,
};
use crate::mcp_poison_canary::{scan_mcp_tool_output, PoisonScanRequest};
use crate::mpa_export_gate::{verify_mpa_export, MpaVerifyRequest};
use crate::pack_llms_txt::{all_pack_llms_sheets, pack_llms_sheet, plan_affected_tests};
use crate::spec_to_project::SpecTask;
use crate::tee_profile::{validate_tee_profile, TeeServingProfile};

/// Query parameters for `GET /v1/nexus/packs/llms-txt`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmsTxtQuery {
    pub pack_id: Option<String>,
}

/// `GET /v1/nexus/packs/llms-txt[?pack_id=...]`: offline version-pinned cheatsheets.
pub async fn handle_packs_llms_txt(Query(q): Query<LlmsTxtQuery>) -> Response {
    if let Some(id) = q
        .pack_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return match pack_llms_sheet(id) {
            Some(sheet) => Json(json!({ "ok": true, "sheet": sheet })).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": "unknown pack_id" })),
            )
                .into_response(),
        };
    }
    let sheets = all_pack_llms_sheets();
    Json(json!({ "ok": true, "count": sheets.len(), "sheets": sheets })).into_response()
}

/// Body for `POST /v1/nexus/packs/validate-contract`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractValidateBody {
    pub contract: CapabilityContract,
    #[serde(default)]
    pub manifest_raw: String,
    #[serde(default)]
    pub public_key_hex: String,
    #[serde(default)]
    pub signature_hex: String,
}

/// `POST /v1/nexus/packs/validate-contract`: validates `needs`/`fails`/`provide` and optional Ed25519 sig.
pub async fn handle_packs_validate_contract(Json(body): Json<ContractValidateBody>) -> Response {
    if let Err(err) = validate_capability_contract(&body.contract) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response();
    }
    let mut sig_verified = false;
    if !body.public_key_hex.is_empty() || !body.signature_hex.is_empty() {
        if let Err(err) = verify_manifest_signature(
            body.manifest_raw.as_bytes(),
            &body.public_key_hex,
            &body.signature_hex,
        ) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "ok": false, "error": err.to_string() })),
            )
                .into_response();
        }
        sig_verified = true;
    }
    Json(json!({
        "ok": true,
        "tool_id": body.contract.tool_id,
        "signature_verified": sig_verified,
    }))
    .into_response()
}

/// Body for `POST /v1/nexus/spec2proj/affected-tests`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedTestsBody {
    pub tasks: Vec<SpecTask>,
}

/// `POST /v1/nexus/spec2proj/affected-tests`: maps `owned_files` to minimal validation targets.
pub async fn handle_spec2proj_affected_tests(Json(body): Json<AffectedTestsBody>) -> Response {
    if body.tasks.len() > crate::spec_to_project::MAX_SPEC_TASKS {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "too many tasks" })),
        )
            .into_response();
    }
    let plan = plan_affected_tests(&body.tasks);
    Json(json!({ "ok": true, "plan": plan })).into_response()
}

/// `POST /v1/nexus/security/mcp-poison-scan`: scans untrusted MCP output (`OWASP LLM06`).
pub async fn handle_mcp_poison_scan(Json(body): Json<PoisonScanRequest>) -> Response {
    match scan_mcp_tool_output(&body) {
        Ok(scan) => Json(json!({ "ok": true, "scan": scan })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/security/mpa-verify`: verifies `k-of-n` Ed25519 export quorum (`RAND SL3–SL4`).
pub async fn handle_mpa_verify(Json(body): Json<MpaVerifyRequest>) -> Response {
    match verify_mpa_export(&body) {
        Ok(decision) => Json(json!({ "ok": true, "decision": decision })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/security/anomaly-eval`: scores off-hours/holiday credential pivots & DLP spikes.
pub async fn handle_anomaly_eval(Json(body): Json<AnomalyAuditRequest>) -> Response {
    match evaluate_anomaly_window(&body) {
        Ok(report) => Json(json!({ "ok": true, "report": report })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/tee/validate-profile`: validates H100/B200 CC profiles vs. bounce-buffer trap.
pub async fn handle_tee_validate_profile(Json(body): Json<TeeServingProfile>) -> Response {
    match validate_tee_profile(&body) {
        Ok(verdict) => Json(json!({ "ok": true, "verdict": verdict })).into_response(),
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
    async fn routes_return_expected_statuses() {
        assert_eq!(
            handle_packs_llms_txt(Query(LlmsTxtQuery { pack_id: None }))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            handle_packs_llms_txt(Query(LlmsTxtQuery {
                pack_id: Some("pack-missing".into())
            }))
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            handle_mcp_poison_scan(Json(PoisonScanRequest {
                tool_name: "peer-fetch".into(),
                output: "clean output".into(),
                canaries: vec!["CAN-9999".into()],
            }))
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            handle_tee_validate_profile(Json(TeeServingProfile {
                enabled: true,
                gpu_class: "gtx-960".into(),
                async_staging: false,
                command_batching: false,
                sync_bounce_buffers: false,
                attestation_required: true,
            }))
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
