// =============================================================================
// File: crates/nexus-runtime/src/batch631_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch631 (Phase 1 opt-in
//          Blood/FTLC toolchain catalog & dual-compiler release gate,
//          Anti-Goodhart shadow-parity gate, and Rattle contract validator).
// Security controls (CWE-20, CWE-306, CWE-400; NIST SP 800-53 AC-3/CM-7/SA-11;
//   OWASP ASVS L2 V4.1/V5.1/V14.2):
//   - Authenticated via `server.rs` default management gate.
//   - `deny_unknown_fields`, bounded payloads, fail-closed errors.
// Dependencies: `anti_goodhart`, `rattle_contract`, `toolchain_catalog`.
// =============================================================================

//! Management-gated HTTP routes for `batch631` toolchains, Anti-Goodhart & Rattle.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::anti_goodhart::{evaluate_anti_goodhart, AntiGoodhartRequest};
use crate::rattle_contract::{validate_rattle_contract, RattleContractSpec};
use crate::toolchain_catalog::{check_release_compiler, default_toolchains, ToolchainError};

/// `GET /v1/nexus/toolchains`: lists the 7 opt-in developer/sandbox toolchains.
pub async fn handle_toolchains() -> Response {
    let items = default_toolchains();
    Json(json!({ "ok": true, "count": items.len(), "toolchains": items })).into_response()
}

/// Body for `POST /v1/nexus/toolchains/check-release`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCheckBody {
    pub toolchain_id: String,
}

/// `POST /v1/nexus/toolchains/check-release`: blocks dev-check-only compilers from releases.
pub async fn handle_toolchains_check_release(Json(body): Json<ReleaseCheckBody>) -> Response {
    match check_release_compiler(&body.toolchain_id) {
        Ok(verdict) => Json(json!({ "ok": true, "verdict": verdict })).into_response(),
        Err(err @ ToolchainError::Unknown(_)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/bench/anti-goodhart-gate`: enforces shadow-parity promotion gate.
pub async fn handle_anti_goodhart_gate(Json(body): Json<AntiGoodhartRequest>) -> Response {
    match evaluate_anti_goodhart(&body) {
        Ok(decision) => Json(json!({ "ok": true, "decision": decision })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/rattle/validate-contract`: validates `requires`/`ensures` leaf descriptor.
pub async fn handle_rattle_validate_contract(Json(body): Json<RattleContractSpec>) -> Response {
    match validate_rattle_contract(&body) {
        Ok(()) => Json(json!({
            "ok": true,
            "module_path": body.module_path,
            "function": body.function,
        }))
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
    async fn routes_enforce_dual_compiler_and_anti_goodhart_gates() {
        assert_eq!(handle_toolchains().await.status(), StatusCode::OK);
        assert_eq!(
            handle_toolchains_check_release(Json(ReleaseCheckBody {
                toolchain_id: "ftlc-dev-check".into(),
            }))
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            handle_toolchains_check_release(Json(ReleaseCheckBody {
                toolchain_id: "clang-gcc-msvc".into(),
            }))
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            handle_anti_goodhart_gate(Json(AntiGoodhartRequest {
                synthetic_pass_bps: 12_000,
                shadow_parity_bps: 0,
                shadow_samples: 0,
                min_shadow_samples: 0,
                min_shadow_parity_bps: 0,
                independent_review_ok: false,
                agent_modified_test_dir: false,
            }))
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
