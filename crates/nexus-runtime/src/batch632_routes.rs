// =============================================================================
// File: crates/nexus-runtime/src/batch632_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch632 (OpenLife
//          safety invariants, honest 4-bucket HorizonKV receipts, StrideKV
//          batch-sync planner, SmolSwarm board validator, Ollama disk KV hints,
//          and opt-in light media pack descriptors).
// Security controls (CWE-20, CWE-306, CWE-400; NIST SP 800-53 AC-3/CM-7/SI-10;
//   OWASP ASVS L2 V4.1/V5.1/V14.2).
// =============================================================================

//! Management-gated HTTP routes for `batch632`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::kv_tier_accounting::{
    ollama_disk_kv_hints, plan_stride_kv_step, validate_kv_receipt, KvFourBucketReceipt,
    StrideKvRequest,
};
use crate::media_pack_descriptors::default_media_pack_descriptors;
use crate::openlife_policy::{
    evaluate_openlife_action, AgentHireQuote, OpenLifeAction, OpenLifePolicyConfig,
};
use crate::smolswarm_board::{validate_swarm_board, SwarmMessage};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLifeEvalBody {
    pub config: OpenLifePolicyConfig,
    pub action: OpenLifeAction,
    #[serde(default)]
    pub quote: Option<AgentHireQuote>,
}

/// `POST /v1/nexus/openlife/evaluate`: evaluates OpenLife safety invariants.
pub async fn handle_openlife_evaluate(Json(body): Json<OpenLifeEvalBody>) -> Response {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match evaluate_openlife_action(&body.config, body.action, body.quote.as_ref(), now) {
        Ok(eval) => Json(json!({ "ok": true, "evaluation": eval })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/kv/stride-plan`: uniform `s=2` StrideKV batch-sync refresh planner.
pub async fn handle_kv_stride_plan(Json(body): Json<StrideKvRequest>) -> Response {
    match plan_stride_kv_step(&body) {
        Ok(dec) => Json(json!({
            "ok": true,
            "decision": dec,
            "ollama_disk_kv_hints": ollama_disk_kv_hints(),
        }))
        .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/kv/validate-receipt`: honest 4-bucket HorizonKV receipt validator.
pub async fn handle_kv_validate_receipt(Json(body): Json<KvFourBucketReceipt>) -> Response {
    match validate_kv_receipt(&body) {
        Ok(sum) => Json(json!({ "ok": true, "summary": sum })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmValidateBody {
    pub messages: Vec<SwarmMessage>,
}

/// `POST /v1/nexus/swarm/validate-board`: validates SmolSwarm message-board protocol.
pub async fn handle_swarm_validate_board(Json(body): Json<SwarmValidateBody>) -> Response {
    match validate_swarm_board(&body.messages) {
        Ok(rep) => Json(json!({ "ok": true, "report": rep })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/media-packs`: lists deny-by-default light audio/TTS/video pack descriptors.
pub async fn handle_media_packs() -> Response {
    let items = default_media_pack_descriptors();
    Json(json!({
        "ok": true,
        "count": items.len(),
        "media_packs": items,
        "ollama_disk_kv_hints": ollama_disk_kv_hints(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn routes_return_expected_statuses() {
        assert_eq!(handle_media_packs().await.status(), StatusCode::OK);
        assert_eq!(
            handle_kv_validate_receipt(Json(KvFourBucketReceipt {
                model_id: "m".into(),
                context_tokens: 1024,
                model_weights_bytes: 1000,
                ssm_linear_state_bytes: 0,
                active_hot_kv_bytes: 0,
                cold_ssd_paged_bytes: 500,
                prefill_duration_ms: 0,
                reopen_duration_ms: 0,
            }))
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
