// =============================================================================
// File: crates/nexus-runtime/src/batch633_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch633 (`NEXUS-UMFS-v1`
//          manifest validator, opt-in AGPL-3.0 `Heretic` CLI descriptor/argv
//          builder, and 3-axis hardware/k-pool/Möbius placement evaluator).
// Security controls (CWE-20, CWE-78, CWE-306, CWE-400, CWE-502;
//   NIST SP 800-53 AC-3/CM-7/SI-7/SI-10; OWASP ASVS L2 V4.1/V5.1/V14.2).
// =============================================================================

//! Management-gated HTTP routes for `batch633`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::heretic_adapter::{build_heretic_argv, default_heretic_descriptor, HereticPlanRequest};
use crate::hw_tier_matrix::{evaluate_hw_placement, HwPlacementRequest};
use crate::umfs_v1::{validate_umfs_manifest, UmfsManifest};

/// `POST /v1/nexus/umfs/validate`: validates a `nexus.umfs.v1` model sidecar.
pub async fn handle_umfs_validate(Json(body): Json<UmfsManifest>) -> Response {
    match validate_umfs_manifest(&body) {
        Ok(()) => Json(json!({
            "ok": true,
            "schema": body.schema,
            "model_id": body.model_id,
        }))
        .into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/heretic/descriptor`: returns opt-in AGPL-3.0 CLI-only descriptor.
pub async fn handle_heretic_descriptor() -> Response {
    Json(json!({ "ok": true, "descriptor": default_heretic_descriptor() })).into_response()
}

/// `POST /v1/nexus/heretic/plan`: builds safe argv after AGPL-3.0 + sandbox checks.
pub async fn handle_heretic_plan(Json(body): Json<HereticPlanRequest>) -> Response {
    match build_heretic_argv(&body) {
        Ok(argv) => Json(json!({ "ok": true, "argv": argv })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/hw/evaluate-placement`: 3-axis placement + `k`-pool + Möbius `Γ`.
pub async fn handle_hw_evaluate_placement(Json(body): Json<HwPlacementRequest>) -> Response {
    match evaluate_hw_placement(&body) {
        Ok(decision) => Json(json!({ "ok": true, "decision": decision })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn routes_enforce_heretic_and_umfs_gates() {
        assert_eq!(handle_heretic_descriptor().await.status(), StatusCode::OK);
        assert_eq!(
            handle_heretic_plan(Json(HereticPlanRequest {
                model_ref: "org/model".into(),
                agpl_consent_accepted: false,
                dual_use_acknowledged: true,
                sandboxed: true,
            }))
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
