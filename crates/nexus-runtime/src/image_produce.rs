// =============================================================================
// File: crates/nexus-runtime/src/image_produce.rs
// Purpose: Connects the image routes to the real SD-Turbo backend
//          (`image_diffusion_candle.rs`): consent check, prompt gate, generation,
//          output gate, PNG encoding, provenance mark, stored and consent-linked
//          output. Used by `POST /v1/nexus/image/generate` and the OpenAI-shaped
//          `POST /v1/images/generations`. Real-run findings W5-F12, F6, F3.
// Inputs:  The validated request fields and the installed model folders.
// Outputs: A stored, marked PNG and its record, or a named refusal; `None` when
//          no SD-Turbo folder is installed (the caller keeps the honest refusal).
// Trust boundary: prompt, size, steps, seed and consent id come from the client.
// Security controls:
//   - W5-F6 / UNX-SEC-15: the prompt passes the gate as an Image prompt (locked
//     child-safety rule, switchable intimate rule) BEFORE the model runs; the
//     pixels pass `check_image_for_prompt` AFTER. With no image classifier
//     installed the output cannot be checked, so generation is refused (fail
//     closed, NIST SC-24) instead of returning an unchecked image.
//   - W5-F3 / UNX-SEC-18: an offered consent id must be valid; the output is
//     linked to it so revoking the consent quarantines the file.
//   - EU AI Act Art. 50: `finish_output` embeds the mark in the PNG and writes the
//     sidecar; the returned bytes are the marked file.
//   - CWE-400: one generation at a time (engine mutex), size, step and prompt caps.
//   - A blocked image is never stored and never returned; the log names the rule
//     and stage only (CWE-532).
// Dependencies: workspace crates only.
// =============================================================================

use std::sync::Arc;

use axum::http::StatusCode;

use crate::image_diffusion_candle::{self as sd, SdTurbo};
use crate::media_content_gate::{GateDecision, Stage};
use crate::media_output_registry::OutputRecord;
use crate::media_produce::{consent_gate, finish_output, gate_text, log_block};
use crate::media_safeguards::{ConsentScope, MediaKind};
use crate::server::RuntimeAppState;

/// One text-to-image request, already shape-checked by the route.
pub struct ImageRequest {
    pub prompt: String,
    pub width: u32,
    pub height: u32,
    pub steps: u32,
    pub seed: Option<u64>,
    pub consent_id: Option<String>,
    /// Image-to-image: the starting picture, or `None` for text-to-image.
    pub init: Option<InitSource>,
    /// Image-to-image noise strength, 0.05..=1.0 (higher changes more).
    pub strength: f64,
}

/// Where the starting picture of an image-to-image run comes from.
pub enum InitSource {
    /// A PNG sent by the caller (base64). External: needs a face-identity consent.
    Base64(String),
    /// One of this product's own live outputs (an image). Needs no extra consent.
    Output(String),
}

/// Largest starting picture accepted, in bytes (after base64 decoding).
const MAX_INIT_BYTES: usize = 8 * 1024 * 1024;

/// A finished image.
pub struct ImageOut {
    pub record: OutputRecord,
    /// The marked PNG bytes as stored.
    pub png: Vec<u8>,
    pub seed: u64,
    pub checked_by: Vec<String>,
}

/// Standard base64 (RFC 4648, with padding); small and dependency-free.
pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// True when an SD-Turbo folder is installed.
pub fn backend_installed(state: &RuntimeAppState) -> bool {
    sd::find_sd_dir(&state.models_dir).is_some()
}

/// The size, steps and prompt limits of the backend, as a named refusal or `None`.
pub fn check_limits(prompt: &str, width: u32, height: u32, steps: u32) -> Option<String> {
    if prompt.trim().is_empty() || prompt.chars().count() > 2000 {
        return Some("prompt-length-invalid".into());
    }
    if !(sd::MIN_SIDE..=sd::MAX_SIDE).contains(&width)
        || !(sd::MIN_SIDE..=sd::MAX_SIDE).contains(&height)
        || !width.is_multiple_of(64)
        || !height.is_multiple_of(64)
    {
        return Some(format!(
            "size-unsupported:this backend makes multiples of 64 from {} to {}",
            sd::MIN_SIDE,
            sd::MAX_SIDE
        ));
    }
    if steps == 0 || steps > sd::MAX_STEPS {
        return Some(format!(
            "steps-out-of-range:1..={} (SD-Turbo needs 1 to 4)",
            sd::MAX_STEPS
        ));
    }
    None
}

/// Runs the whole pipeline. `None` when no backend is installed.
pub async fn produce_image(
    state: &Arc<RuntimeAppState>,
    req: ImageRequest,
) -> Option<Result<ImageOut, (StatusCode, String)>> {
    let dir = sd::find_sd_dir(&state.models_dir)?;
    Some(run(state, dir, req).await)
}

async fn run(
    state: &Arc<RuntimeAppState>,
    dir: std::path::PathBuf,
    req: ImageRequest,
) -> Result<ImageOut, (StatusCode, String)> {
    if let Some(r) = check_limits(&req.prompt, req.width, req.height, req.steps) {
        return Err((StatusCode::BAD_REQUEST, r));
    }
    // Consent: an image from text needs none, but an offered id must be valid.
    if let Some(c) = req.consent_id.as_deref() {
        if state
            .media_safety
            .read()
            .await
            .consents
            .check(c, ConsentScope::FaceIdentity)
            .is_err()
        {
            return Err((StatusCode::FORBIDDEN, "consent-invalid-or-revoked".into()));
        }
    }
    // An outside picture can show a real person, so it takes the face-identity
    // scope; our own output or plain text-to-image takes the ordinary path.
    let external_init = matches!(req.init, Some(InitSource::Base64(_)));
    let job = if external_init {
        "face-identity"
    } else {
        "image-generate"
    };
    if external_init && req.consent_id.is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            "consent-required:an outside starting picture needs a face-identity consent".into(),
        ));
    }
    if req.init.is_some() && !(0.05..=1.0).contains(&req.strength) {
        return Err((
            StatusCode::BAD_REQUEST,
            "strength-out-of-range:0.05..=1.0".into(),
        ));
    }
    consent_gate(state, job, MediaKind::Image, req.consent_id.as_deref())
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e))?;
    // Fail closed before any work when the pixels could not be checked afterwards.
    if !state.content_gate.read().await.has_image_classifier() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "content-blocked:ms-child-safety-block:no-image-classifier-installed".into(),
        ));
    }
    // 1. Prompt gate.
    gate_text(
        state,
        MediaKind::Image,
        &req.prompt,
        Stage::Prompt,
        "production-image",
    )
    .await
    .map_err(|r| (StatusCode::FORBIDDEN, r))?;
    // 1b. Starting picture: decode (hostile input is refused by name), fit to the
    // requested size, and run the same pixel gate on it before it is used.
    let init_px: Option<Vec<u8>> = match &req.init {
        None => None,
        Some(src) => {
            let (w0, h0) = (req.width, req.height);
            let bytes = match src {
                InitSource::Base64(b) => crate::image_codec::base64_decode(b, MAX_INIT_BYTES)
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("init-image-invalid:{e}")))?,
                InitSource::Output(id) => {
                    let (d2, id2) = (state.models_dir.clone(), id.clone());
                    let (rec, bytes) = tokio::task::spawn_blocking(move || {
                        crate::media_output_registry::read_output(&d2, &id2)
                    })
                    .await
                    .map_err(|_| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "init-task-failed".to_string(),
                        )
                    })?
                    .map_err(|e| {
                        (
                            StatusCode::NOT_FOUND,
                            format!("init-output-unavailable:{e}"),
                        )
                    })?;
                    if rec.media != "image" {
                        return Err((StatusCode::BAD_REQUEST, "init-output-not-an-image".into()));
                    }
                    bytes
                }
            };
            let rgb = crate::image_codec::decode_png_rgb(&bytes)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("init-image-invalid:{e}")))?;
            let rgb = crate::image_codec::resize_rgb(&rgb, w0, h0)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("init-image-invalid:{e}")))?;
            let gate = state.content_gate.read().await.clone();
            let registry = state.media_safety.read().await.registry.clone();
            let (px2, p2) = (rgb.pixels.clone(), req.prompt.clone());
            let d = tokio::task::spawn_blocking(move || {
                gate.check_image_for_prompt(&registry, &px2, w0, h0, false, &p2)
            })
            .await
            .map_err(|_| {
                (
                    StatusCode::FORBIDDEN,
                    "content-blocked:ms-child-safety-block:gate-task-failed".to_string(),
                )
            })?;
            if let GateDecision::Allow { .. } = d {
            } else {
                return Err((
                    StatusCode::FORBIDDEN,
                    log_block(&d, "production-image-input"),
                ));
            }
            Some(rgb.pixels)
        }
    };
    // 2. Generate (one at a time; the engine loads on first use and stays resident).
    let seed = match req.seed {
        Some(s) => s,
        None => {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "random-source-unavailable".to_string(),
                )
            })?;
            u64::from_le_bytes(b)
        }
    };
    let st = state.clone();
    let (prompt, w, h, steps, strength) = (
        req.prompt.clone(),
        req.width,
        req.height,
        req.steps,
        req.strength,
    );
    let generated = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String), String> {
        let mut slot = st
            .image_engine
            .lock()
            .map_err(|_| "engine-lock-poisoned".to_string())?;
        if slot.is_none() {
            *slot = Some(SdTurbo::load(&dir)?);
        }
        let engine = slot.as_ref().ok_or("engine-missing")?;
        let rgb = match init_px.as_deref() {
            Some(px) => engine.generate_img2img(&prompt, w, h, steps, seed, px, strength)?,
            None => engine.generate(&prompt, w, h, steps, seed)?,
        };
        Ok((rgb, engine.model_sha256.clone()))
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "generation-task-failed".to_string(),
        )
    })?
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("generation-failed:{e}"),
        )
    })?;
    let (rgb, model_sha) = generated;
    // 3. Output gate on the pixels (the prompt gives the child-safety context).
    let registry = state.media_safety.read().await.registry.clone();
    let gate = state.content_gate.read().await.clone();
    let (rgb2, p2) = (rgb.clone(), req.prompt.clone());
    let decision = tokio::task::spawn_blocking(move || {
        gate.check_image_for_prompt(&registry, &rgb2, w, h, false, &p2)
    })
    .await
    .map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "content-blocked:ms-child-safety-block:gate-task-failed".to_string(),
        )
    })?;
    let checked_by = match decision {
        GateDecision::Allow { checked_by, .. } => checked_by,
        deny => return Err((StatusCode::FORBIDDEN, log_block(&deny, "production-image"))),
    };
    // 4. Encode, mark, store, link.
    let png = sd::encode_png_rgb(&rgb, w, h).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let record = finish_output(
        state,
        "image",
        "png",
        png,
        "sd-turbo",
        &model_sha,
        "candle-sd-turbo",
        req.consent_id.as_deref(),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (dir2, id) = (state.models_dir.clone(), record.id.clone());
    let (_, stored) =
        tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&dir2, &id))
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored-output-unreadable".to_string(),
                )
            })?
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored-output-unreadable".to_string(),
                )
            })?;
    Ok(ImageOut {
        record,
        png: stored,
        seed,
        checked_by,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn limits_are_named() {
        assert!(check_limits("a red cube", 512, 512, 1).is_none());
        assert!(check_limits("", 512, 512, 1)
            .unwrap()
            .starts_with("prompt-length-invalid"));
        assert!(check_limits("x", 500, 512, 1)
            .unwrap()
            .starts_with("size-unsupported"));
        assert!(check_limits("x", 1024, 512, 1)
            .unwrap()
            .starts_with("size-unsupported"));
        assert!(check_limits("x", 512, 512, 0)
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits("x", 512, 512, 9)
            .unwrap()
            .starts_with("steps-out-of-range"));
        assert!(check_limits(&"x".repeat(2001), 512, 512, 1).is_some());
    }
}
