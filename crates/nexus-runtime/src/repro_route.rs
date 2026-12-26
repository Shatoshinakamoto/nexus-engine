// =============================================================================
// File: crates/nexus-runtime/src/repro_route.rs
// Purpose: `POST /v1/nexus/repro/pack` (fourth mode CAP-553, 2026-12-07): one-click `.nxrepro`
//          failure-reproduction bundle over HTTP. Runs one generation step on a model from the
//          models folder and returns the `ReproCapsule` (CAP-426, `repro_capsule.rs`): model
//          SHA-256, prompt + token ids, sampling parameters including the RNG seed, slice ids, an
//          optional state checkpoint, Airlock artifacts / tool fixture recordings, and the produced
//          token ids. Secrets are scrubbed before anything is packed.
// Inputs:  JSON body (see `ReproPackRequest`), untrusted.
// Outputs: JSON {capsule, capsule_sha256, capsule_bytes, output_tokens, artifacts_scrubbed, ...}.
// Trust boundary: HTTP client -> runtime. Management route (token required when one is set),
//          because a capsule contains prompts and tool output.
// Security controls:
//   - CWE-306: path is in MANAGEMENT_PATHS (management token when configured).
//   - CWE-400: body limited by the api_surface row (4 MiB); max_tokens 1..=512; at most 64
//     artifacts of 1 MiB and 64 slice ids; checkpoint 4 MiB (capsule caps apply as well).
//   - CWE-200 / CWE-532: artifact text is passed through the outbound secret scrubber
//     (`scrub_secrets_for_mesh`: PEM blocks, bearer tokens, common API key prefixes) before it is
//     packed; a prompt that contains such a string is REFUSED (422) instead of redacted, because
//     redacting it would change the token ids and make the capsule not replay. Nothing is logged.
//   - CWE-22: the model is resolved strictly inside the models folder (`resolve_model_path`).
//   - CWE-20: ids allow-listed by `CapsuleBlob::new`; numeric fields range-checked.
//   - Generation runs on a blocking thread so the async workers stay responsive.
// Dependencies: base64 0.22.1 (already a runtime dependency) for the optional checkpoint.
// =============================================================================

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::repro_capsule::{CapsuleBlob, ReproCapsule};
use crate::server::RuntimeAppState;
use crate::GenParams;

const MAX_ARTIFACTS: usize = 64;
const MAX_ARTIFACT_BYTES: usize = 1024 * 1024;
const MAX_SLICES: usize = 64;
const MAX_PROMPT_BYTES: usize = 64 * 1024;

/// One artifact or tool fixture recording to pack (text; binary goes through the Airlock id).
#[derive(Debug, Clone, Deserialize)]
pub struct ReproArtifact {
    /// Artifact id, `[A-Za-z0-9_:.-]`, at most 128 bytes.
    pub id: String,
    /// Recorded text (tool output, concept map, fixture).
    pub text: String,
}

/// Request body for `POST /v1/nexus/repro/pack`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReproPackRequest {
    /// Model name in the models folder (`.nexus`/`.nxm`).
    pub model: String,
    /// Prompt of the failing step (must not contain secrets).
    pub prompt: String,
    /// 1..=512 (default 64).
    pub max_tokens: Option<usize>,
    /// 0.0..=2.0 (default 0.7).
    pub temperature: Option<f32>,
    /// 0..=1000 (default 0 = off).
    pub top_k: Option<usize>,
    /// (0, 1] (default 1.0).
    pub top_p: Option<f32>,
    /// RNG seed (default 0).
    pub seed: Option<u64>,
    /// Slice ids the caller ran, at most 64.
    #[serde(default)]
    pub slice_ids: Vec<String>,
    /// Artifacts / tool fixtures, at most 64 of 1 MiB.
    #[serde(default)]
    pub artifacts: Vec<ReproArtifact>,
    /// Optional state checkpoint (e.g. SSM state), standard base64, at most 4 MiB decoded.
    pub checkpoint_b64: Option<String>,
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

/// `POST /v1/nexus/repro/pack` handler. See the file header for the contract and controls.
pub async fn handle_v1_nexus_repro_pack(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ReproPackRequest>,
) -> Response {
    let bad = |m: &str| refuse(StatusCode::BAD_REQUEST, m);
    if req.prompt.is_empty() || req.prompt.len() > MAX_PROMPT_BYTES {
        return bad("prompt must be 1..65536 bytes");
    }
    // SECURITY: a secret in the prompt is refused, never packed (CWE-200); see header.
    if crate::fourth_mode::scrub_secrets_for_mesh(&req.prompt) != req.prompt {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "prompt contains a credential-like string; remove it before packing",
        );
    }
    let max_tokens = req.max_tokens.unwrap_or(64);
    let temperature = req.temperature.unwrap_or(0.7);
    let top_k = req.top_k.unwrap_or(0);
    let top_p = req.top_p.unwrap_or(1.0);
    if !(1..=512).contains(&max_tokens)
        || !(0.0..=2.0).contains(&temperature)
        || top_k > 1000
        || !(top_p > 0.0 && top_p <= 1.0)
    {
        return bad("sampling parameter out of range");
    }
    if req.slice_ids.len() > MAX_SLICES || req.artifacts.len() > MAX_ARTIFACTS {
        return bad("too many slice ids or artifacts (max 64)");
    }
    for s in &req.slice_ids {
        // SECURITY: same allow-list as artifact ids (CWE-20).
        if s.is_empty()
            || s.len() > 128
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'))
        {
            return bad("invalid slice id");
        }
    }
    let mut artifacts = Vec::with_capacity(req.artifacts.len());
    let mut scrubbed = 0usize;
    for a in &req.artifacts {
        if a.text.len() > MAX_ARTIFACT_BYTES {
            return bad("artifact exceeds 1 MiB");
        }
        // SECURITY: outbound secret scrubber before packing (CWE-200, CWE-532).
        let clean = crate::fourth_mode::scrub_secrets_for_mesh(&a.text);
        if clean != a.text {
            scrubbed += 1;
        }
        match CapsuleBlob::new(&a.id, clean.as_bytes()) {
            Ok(b) => artifacts.push(b),
            Err(_) => return bad("invalid artifact id"),
        }
    }
    let checkpoint = match &req.checkpoint_b64 {
        None => None,
        Some(b64) => {
            if b64.len() > 6 * 1024 * 1024 {
                return bad("checkpoint exceeds 4 MiB");
            }
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
                return bad("checkpoint_b64 is not valid base64");
            };
            match CapsuleBlob::new("checkpoint", &bytes) {
                Ok(b) => Some(b),
                Err(_) => return bad("checkpoint exceeds 4 MiB"),
            }
        }
    };
    // SECURITY: model resolved strictly inside the models folder (CWE-22).
    let path = match crate::server::resolve_model_path(&state.models_dir, &req.model) {
        Ok(p) => p,
        Err(e) => return crate::server::api_error_response(e),
    };
    // SECURITY: question and answer pass the content check of the chat routes. The capsule holds the answer as token
    // ids, which anybody with the model can turn back into text (CWE-693). The question is checked before the model is loaded.
    if let Err(e) = crate::server::gate_chat_text(
        &state,
        &req.prompt,
        crate::media_content_gate::Stage::Prompt,
    )
    .await
    {
        return e.into_response();
    }
    let engine = match state.get_or_load_engine(&req.model).await {
        Ok(e) => e,
        Err(e) => return crate::server::api_error_response(e),
    };
    let params = GenParams {
        max_tokens,
        temperature,
        top_k,
        top_p,
        seed: req.seed.unwrap_or(0),
        ..GenParams::default()
    };
    let prompt = req.prompt.clone();
    let slice_ids = req.slice_ids.clone();
    let recorded = tokio::task::spawn_blocking(move || {
        ReproCapsule::record(
            &engine, &path, &prompt, &params, slice_ids, checkpoint, artifacts,
        )
    })
    .await;
    let (res, cap) = match recorded {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return crate::server::api_error_response(e),
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "repro step failed"),
    };
    if let Err(e) =
        crate::server::gate_chat_text(&state, &res.text, crate::media_content_gate::Stage::Output)
            .await
    {
        return e.into_response();
    }
    let bytes = match cap.to_bytes() {
        Ok(b) => b,
        Err(e) => return crate::server::api_error_response(e),
    };
    Json(json!({
        "format": cap.format,
        "capsule": cap,
        "capsule_sha256": hex::encode(Sha256::digest(&bytes)),
        "capsule_bytes": bytes.len(),
        "output_tokens": res.token_ids.len(),
        "artifacts_scrubbed": scrubbed,
        "file_name": format!("{}.nxrepro", &hex::encode(Sha256::digest(&bytes))[..16]),
    }))
    .into_response()
}
