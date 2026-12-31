// =============================================================================
// File: crates/nexus-runtime/src/batch634_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch634:
//   - POST /v1/nexus/grants/recompute      (Octopus-SI-OS pure narrowing grant)
//   - POST /v1/nexus/model-yaml/validate   (NTI-117 open model.yaml parser)
//   - POST /v1/nexus/prompts/frame         (NTI-111 / NTI-144 prompt framing)
//   - GET  /v1/nexus/storage/audit-policy  (read-only symlink-refusing policy)
// Security: CWE-20, CWE-59, CWE-306, CWE-918; NIST SP 800-53 AC-3/AC-6/SI-10.
// =============================================================================

//! Management-gated HTTP routes for `batch634`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::octopus_grant_audit::{
    recompute_effective_grant, RecomputeGrantRequest, MAX_AUDIT_ENTRIES,
};
use crate::open_model_yaml::{assess_model_yaml, ModelYamlInput};
use crate::prompt_framing::{frame_agent_prompt, PromptFrameRequest};

/// `POST /v1/nexus/grants/recompute`: recomputes effective capability grants deterministically.
pub async fn handle_grants_recompute(Json(body): Json<RecomputeGrantRequest>) -> Response {
    let eff = recompute_effective_grant(&body);
    Json(json!({ "ok": true, "effective_grant": eff })).into_response()
}

/// `POST /v1/nexus/model-yaml/validate`: validates open `model.yaml` without fetching remote hubs.
pub async fn handle_model_yaml_validate(Json(body): Json<ModelYamlInput>) -> Response {
    match assess_model_yaml(&body) {
        Ok(assessment) => Json(json!({ "ok": true, "assessment": assessment })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/prompts/frame`: applies NTI-111 / NTI-144 framing (unless `lcb_verbatim`).
pub async fn handle_prompts_frame(Json(body): Json<PromptFrameRequest>) -> Response {
    match frame_agent_prompt(&body) {
        Ok(framed) => Json(json!({ "ok": true, "framed": framed })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/storage/audit-policy`: reports read-only offline storage audit guardrails.
pub async fn handle_storage_audit_policy() -> Response {
    Json(json!({
        "ok": true,
        "read_only": true,
        "follows_symlinks": false,
        "max_audit_entries": MAX_AUDIT_ENTRIES,
        "byte_encoding": "decimal_string",
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batch634_route_handlers_behave_expectedly() {
        assert_eq!(handle_storage_audit_policy().await.status(), StatusCode::OK);
        assert_eq!(
            handle_model_yaml_validate(Json(ModelYamlInput {
                id: "bad".into(),
                source_url: "http://insecure.example/m".into(),
                license_spdx: None,
                context_length: None,
                temperature: None,
                top_p: None,
            }))
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
