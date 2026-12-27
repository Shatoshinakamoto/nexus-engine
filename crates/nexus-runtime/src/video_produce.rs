// =============================================================================
// File: crates/nexus-runtime/src/video_produce.rs
// Purpose: Serves `POST /v1/nexus/video/generate` and the video job natively
//          (UNX-RUN-10 / UNX-API-09, 2026-12-08): text-to-video,
//          image-to-video and image-text-to-video on the installed SD 2.1
//          multi-step folder with the Text2Video-Zero method (`video_zero.rs`),
//          gated both ways, written as an animated GIF with the provenance mark
//          and stored like every other generated file.
// Inputs:  the already schema-validated request (`video_audio_backend`), an
//          optional digest-keyed upload handle for the starting picture.
// Outputs: the stored output record, the GIF bytes and a render report.
// Trust boundary: the request and the uploaded picture are client controlled;
//          the model folder is local and read only.
// Security controls:
//   - CWE-20 / CWE-400: the backend's own limits (`video_zero::check`) run
//     before consent, gates or model work; frames 2..=16, sides <= 512, a
//     latent budget, steps 4..=100.
//   - CWE-22: the starting picture is read only through the upload store's
//     digest-keyed name inside the media root, and its SHA-256 must equal the
//     handle (NIST SI-7).
//   - Consent: an outside picture can show a real person, so image-to-video
//     needs a face-identity consent, exactly like image-to-image.
//   - W5-F6: the prompt and negative prompt pass the text gate; the starting
//     picture and EVERY rendered frame pass the image classifier gate (fail
//     closed when no classifier is installed).
//   - EU AI Act Art. 50: the GIF carries the machine-readable mark
//     (`media_provenance`, application extension) and a plain-language comment.
//   - CWE-209 / CWE-532: fixed refusal strings; prompts and pixels never logged.
// Dependencies: workspace crates only (gif =0.14.2 already pinned).
// =============================================================================

use std::sync::Arc;

use axum::http::StatusCode;
use sha2::{Digest, Sha256};

use crate::image_diffusion_sd::SdPipeline;
use crate::media_content_gate::{GateDecision, Stage};
use crate::media_output_registry::OutputRecord;
use crate::media_produce::{consent_gate, finish_output, gate_text, log_block};
use crate::media_safeguards::{ConsentScope, MediaKind};
use crate::server::RuntimeAppState;
use crate::video_zero::{VideoReport, VideoRequest, DEFAULT_MOTION};

/// Defaults of the native backend (small enough for a CPU).
pub const DEFAULT_SIDE: u32 = 256;
pub const DEFAULT_FRAMES: usize = 8;
pub const DEFAULT_STEPS: u32 = 20;
pub const DEFAULT_GUIDANCE: f64 = 7.5;
pub const DEFAULT_FPS: f64 = 4.0;
/// Image-to-video strength when the request names none (`noise_aug_strength` carries it).
pub const DEFAULT_I2V_STRENGTH: f64 = 0.35;
/// Largest starting picture read from the upload store.
const MAX_INIT_BYTES: u64 = 16 * 1024 * 1024;
/// Model and backend labels for the provenance record.
pub const MODEL_NAME: &str = "sd2-multistep";
pub const BACKEND: &str = "candle-sd2-text2video-zero";

/// One native video request (after the schema check).
#[derive(Debug, Clone)]
pub struct VideoGen {
    pub task: String,
    pub prompt: String,
    pub negative: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub frames: Option<u32>,
    pub fps: Option<f64>,
    pub steps: Option<u32>,
    pub guidance: Option<f64>,
    pub seed: Option<u64>,
    /// 0..=255; 127 (the default) is the Text2Video-Zero motion of 12 (512-grid pixels per frame).
    pub motion_bucket_id: Option<u32>,
    /// Image-to-video strength 0.05..=1.0.
    pub strength: Option<f64>,
    pub init_image_handle: Option<String>,
    pub consent_id: Option<String>,
}

/// The finished clip.
#[derive(Debug, Clone)]
pub struct VideoOut {
    pub record: OutputRecord,
    pub gif: Vec<u8>,
    pub seed: u64,
    pub frames: usize,
    pub fps: f64,
    pub width: u32,
    pub height: u32,
    /// Mean absolute change between consecutive frames (0..255).
    pub temporal_change: f64,
    pub report: VideoReport,
    pub checked_by: Vec<String>,
}

/// True when the SD 2.1 multi-step folder is installed (the native video backend).
pub fn backend_installed(state: &RuntimeAppState) -> bool {
    crate::image_diffusion_sd::find_sd2_multistep_dir(&state.models_dir).is_some()
}

fn bad(r: impl Into<String>) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, r.into())
}

/// Reads a digest-keyed upload (PNG or JPEG) and checks its digest (CWE-22, NIST SI-7).
fn read_upload(
    models_dir: &std::path::Path,
    handle: &str,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let root = models_dir.join(crate::api_surface::MEDIA_ROOT_DIR);
    for mime in ["image/png", "image/jpeg"] {
        let rel = crate::api_surface::upload_relative_name(handle, mime)
            .map_err(|_| bad("init-handle-invalid"))?;
        let Ok(path) = crate::api_surface::contained_media_path(&root, &rel) else {
            continue;
        };
        let meta = std::fs::metadata(&path).map_err(|_| bad("init-handle-unreadable"))?;
        if meta.len() > MAX_INIT_BYTES {
            return Err(bad("init-image-too-large"));
        }
        let bytes = std::fs::read(&path).map_err(|_| bad("init-handle-unreadable"))?;
        let digest = format!("{:x}", Sha256::digest(&bytes));
        if !digest.eq_ignore_ascii_case(handle) {
            return Err((StatusCode::CONFLICT, "init-handle-digest-mismatch".into()));
        }
        return Ok(bytes);
    }
    Err((StatusCode::NOT_FOUND, "init-handle-not-found".into()))
}

/// Pixel gate of one frame (fails closed).
async fn gate_pixels(
    state: &Arc<RuntimeAppState>,
    px: Vec<u8>,
    w: u32,
    h: u32,
    prompt: &str,
    component: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let gate = state.content_gate.read().await.clone();
    let registry = state.media_safety.read().await.registry.clone();
    let p = prompt.to_string();
    let d = tokio::task::spawn_blocking(move || {
        gate.check_image_for_prompt(&registry, &px, w, h, false, &p)
    })
    .await
    .map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "content-blocked:ms-child-safety-block:gate-task-failed".to_string(),
        )
    })?;
    match d {
        GateDecision::Allow { checked_by, .. } => Ok(checked_by),
        deny => Err((StatusCode::FORBIDDEN, log_block(&deny, component))),
    }
}

/// Renders, gates, encodes, marks and stores one clip.
///
/// # Errors
/// `(status, reason)` with a fixed reason: a limit (400), consent or content gate (403), a missing upload (404),
/// no image classifier (503), or a render failure (500).
pub async fn produce_video(
    state: &Arc<RuntimeAppState>,
    req: VideoGen,
) -> Result<VideoOut, (StatusCode, String)> {
    let dir = crate::image_diffusion_sd::find_sd2_multistep_dir(&state.models_dir).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        crate::video_audio_backend::render_refusal().to_string(),
    ))?;
    let task = req.task.as_str();
    let wants_init = matches!(task, "image-to-video" | "image-text-to-video");
    if !wants_init && task != "text-to-video" {
        return Err(bad("task-not-video"));
    }
    let width = req.width.unwrap_or(DEFAULT_SIDE);
    let height = req.height.unwrap_or(DEFAULT_SIDE);
    let frames = req.frames.map(|f| f as usize).unwrap_or(DEFAULT_FRAMES);
    let fps = req.fps.unwrap_or(DEFAULT_FPS);
    let motion = DEFAULT_MOTION * req.motion_bucket_id.unwrap_or(127).min(255) as f32 / 127.0;
    let strength = req.strength.unwrap_or(DEFAULT_I2V_STRENGTH);
    // Image-to-video without words: an empty prompt is the unconditional embedding.
    let prompt = if task == "image-to-video" {
        String::new()
    } else {
        req.prompt.clone()
    };
    if task != "image-to-video" && prompt.trim().is_empty() {
        return Err(bad("prompt-required"));
    }
    // SECURITY: CWE-20 / CWE-400 - the backend's own limits first (a dummy picture of the right size stands in for
    // the init check; the real one is checked again after decoding).
    let probe_px = vec![0u8; (width as usize) * (height as usize) * 3];
    let probe = VideoRequest {
        prompt: &prompt,
        negative: &req.negative,
        width,
        height,
        frames,
        steps: req.steps.unwrap_or(DEFAULT_STEPS),
        guidance: req.guidance.unwrap_or(DEFAULT_GUIDANCE),
        motion: (motion, motion),
        seed: 0,
        init: wants_init.then_some((probe_px.as_slice(), strength)),
    };
    crate::video_zero::check(&probe).map_err(bad)?;
    if !fps.is_finite() || !(1.0..=30.0).contains(&fps) {
        return Err(bad("fps-out-of-range:1..=30"));
    }
    if wants_init && req.init_image_handle.is_none() {
        return Err(bad("init-handle-required"));
    }
    // Consent: an outside picture takes the face-identity scope (like image-to-image); text-to-video needs none,
    // but an offered id must be valid.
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
    if wants_init && req.consent_id.is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            "consent-required:an outside starting picture needs a face-identity consent".into(),
        ));
    }
    let job = if wants_init {
        "face-identity"
    } else {
        "video-generate"
    };
    consent_gate(state, job, MediaKind::Video, req.consent_id.as_deref())
        .await
        .map_err(|e| (StatusCode::FORBIDDEN, e))?;
    // Fail closed before any work when the frames could not be checked afterwards.
    if !state.content_gate.read().await.has_image_classifier() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "content-blocked:ms-child-safety-block:no-image-classifier-installed".into(),
        ));
    }
    // 1. Text gates.
    let mut checked_by = Vec::new();
    if !prompt.trim().is_empty() {
        checked_by = gate_text(
            state,
            MediaKind::Video,
            &prompt,
            Stage::Prompt,
            "production-video",
        )
        .await
        .map_err(|r| (StatusCode::FORBIDDEN, r))?;
    }
    if !req.negative.trim().is_empty() {
        gate_text(
            state,
            MediaKind::Video,
            &req.negative,
            Stage::Prompt,
            "production-video",
        )
        .await
        .map_err(|r| (StatusCode::FORBIDDEN, r))?;
    }
    // 2. The starting picture: digest-checked read, decode, fit to the size, pixel gate.
    let init_px = match (&req.init_image_handle, wants_init) {
        (Some(h), true) => {
            let (md, h2) = (state.models_dir.clone(), h.clone());
            let bytes = tokio::task::spawn_blocking(move || read_upload(&md, &h2))
                .await
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "init-task-failed".to_string(),
                    )
                })??;
            let rgb = crate::image_codec::decode_image_rgb(&bytes)
                .map_err(|e| bad(format!("init-image-invalid:{e}")))?;
            let rgb = crate::image_codec::resize_rgb(&rgb, width, height)
                .map_err(|e| bad(format!("init-image-invalid:{e}")))?;
            gate_pixels(
                state,
                rgb.pixels.clone(),
                width,
                height,
                &prompt,
                "production-video-input",
            )
            .await?;
            Some(rgb.pixels)
        }
        _ => None,
    };
    // 3. Render (one SD 2.1 engine, shared with pictures).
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
    let (p2, n2) = (prompt.clone(), req.negative.clone());
    let (steps, guidance) = (
        req.steps.unwrap_or(DEFAULT_STEPS),
        req.guidance.unwrap_or(DEFAULT_GUIDANCE),
    );
    let rendered = tokio::task::spawn_blocking(
        move || -> Result<(Vec<Vec<u8>>, VideoReport, String), String> {
            // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
            let _in_use = st
                .generator_use
                .touch_guard(crate::ogec_lazy::Kind::ImageMultiStep);
            let mut slot = st
                .image_sd2_engine
                .lock()
                .map_err(|_| "engine-lock-poisoned".to_string())?;
            if slot.is_none() {
                // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
                crate::licence_gate::enforce_media("video-model", &dir, &[])?;
                *slot = Some(SdPipeline::load(&dir)?);
            }
            let engine = slot.as_ref().ok_or("engine-missing")?;
            let vr = VideoRequest {
                prompt: &p2,
                negative: &n2,
                width,
                height,
                frames,
                steps,
                guidance,
                motion: (motion, motion),
                seed,
                init: init_px.as_deref().map(|p| (p, strength)),
            };
            let (frames, rep) = engine.generate_video(&vr, &mut |_, _| true)?;
            Ok((frames, rep, engine.model_sha256.clone()))
        },
    )
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "generation-task-failed".to_string(),
        )
    })?
    .map_err(|e| {
        crate::licence_gate::media_answer(&e).unwrap_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("generation-failed:{e}"),
            )
        })
    })?;
    let (px_frames, report, model_sha) = rendered;
    // 4. Every frame passes the pixel gate (the prompt gives the child-safety context).
    for (i, px) in px_frames.iter().enumerate() {
        let by = gate_pixels(
            state,
            px.clone(),
            width,
            height,
            &prompt,
            "production-video",
        )
        .await?;
        if i == 0 {
            for b in by {
                if !checked_by.contains(&b) {
                    checked_by.push(b);
                }
            }
        }
    }
    // 5. Encode, mark, store.
    let temporal_change = crate::video_zero::temporal_change(&px_frames);
    let n_frames = px_frames.len();
    let gif = tokio::task::spawn_blocking(move || {
        crate::video_zero::encode_gif(&px_frames, width, height, fps)
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "encode-task-failed".to_string(),
        )
    })?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let record = finish_output(
        state,
        "video",
        "gif",
        gif,
        MODEL_NAME,
        &model_sha,
        BACKEND,
        req.consent_id.as_deref(),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (d2, id) = (state.models_dir.clone(), record.id.clone());
    let (_, stored) =
        tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&d2, &id))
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
    Ok(VideoOut {
        record,
        gif: stored,
        seed,
        frames: n_frames,
        fps,
        width,
        height,
        temporal_change,
        report,
        checked_by,
    })
}

/// The JSON answer of a finished clip (base64 GIF, record, report).
pub fn answer_json(o: &VideoOut) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "output": o.record,
        "seed": o.seed,
        "format": "gif",
        "frames": o.frames,
        "fps": o.fps,
        "width": o.width,
        "height": o.height,
        "method": "text2video-zero (cross-frame attention + latent motion) on SD 2.1",
        "temporal_change": o.temporal_change,
        "report": o.report,
        "video_base64": crate::image_produce::base64_encode(&o.gif),
        "gate": { "checked_by": o.checked_by, "stages": ["prompt", "frames"] },
    })
}
