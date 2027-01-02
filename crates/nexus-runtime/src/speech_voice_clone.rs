// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/speech_voice_clone.rs
// Purpose: The consent-gated voice-cloning route `POST /v1/nexus/audio/voice-clone`
//          (UNX-RUN-06 "voice cloning"). It speaks a text in the voice of a
//          reference recording: content gate -> consent gate -> bounded decode
//          of the reference -> Piper speech (speech_tts_worker.rs) -> kNN-VC
//          conversion (voice_clone_worker.rs) -> provenance mark -> stored
//          output linked to the consent, so that revoking it quarantines the clone.
// Inputs:  multipart/form-data: a `file` part (the reference WAV) and the
//          scalar fields `input` (text, required), `consent_id` and `speed`.
// Outputs: the marked WAV (headers name the output id, provenance and consent),
//          or a JSON refusal with a fixed reason.
// Trust boundary: everything in the request is untrusted. The route is a
//          management route (token plus local-origin check), so only the
//          owner's app reaches it.
// Security controls:
//   - UNX-D10 / UNX-SEC-15: the text passes the content gate, whose
//     child-safety rule is LOCKED and fails closed, before any worker starts.
//   - UNX-SEC-07 / UNX-SEC-18: while `ms-voice-cloning-consent` is on (default)
//     a valid, unrevoked consent in the `voice-cloning` scope is required; an
//     offered id is always checked, even with the rule switched off. The
//     consent is checked again after the conversion and once more after the
//     store; a revocation that raced the request quarantines the new output.
//   - CWE-20 / CWE-400: field allow-list; the reference is decoded by the
//     bounded WAV decoder and must be 3-60 s; it is re-encoded as plain PCM16
//     before the worker sees it, so the worker never parses client bytes.
//   - EU AI Act Art. 50: `finish_output` writes the provenance mark.
//   - CWE-532: logs and refusals never carry the text or the audio.
// Dependencies: workspace crates only.
// =============================================================================

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::media_content_gate::Stage;
use crate::media_safeguards::{ConsentScope, MediaKind};
use crate::server::RuntimeAppState;
use crate::voice_clone_worker as vc;

/// The scalar fields the route accepts (allow-list).
pub const ALLOWED_FIELDS: [&str; 3] = ["input", "consent_id", "speed"];

fn refuse(status: StatusCode, reason: &str) -> Response {
    (status, Json(json!({ "ok": false, "refused": reason }))).into_response()
}

fn today_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::security_events::unix_to_rfc3339(secs)
        .chars()
        .take(10)
        .collect()
}

/// Encodes 16 kHz `f32` samples as a plain mono PCM16 WAV (the only shape the worker reads).
fn pcm16k_wav(samples: &[f32]) -> Vec<u8> {
    let pcm: Vec<i16> = samples
        .iter()
        .map(|s| (s.clamp(-1.0, 1.0) * 32767.0).round() as i16)
        .collect();
    crate::audio_musicgen_candle::encode_wav_mono16(&pcm, 16_000)
}

/// Checks an offered consent id in the voice-cloning scope.
async fn consent_still_valid(state: &RuntimeAppState, id: &str) -> bool {
    let ms = state.media_safety.read().await;
    ms.consents.check(id, ConsentScope::VoiceCloning).is_ok()
}

/// `POST /v1/nexus/audio/voice-clone`.
pub async fn handle_voice_clone(
    State(state): State<Arc<RuntimeAppState>>,
    request: axum::extract::Request,
) -> Response {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        return refuse(StatusCode::BAD_REQUEST, "multipart-form-data-required");
    }
    let body = match axum::body::to_bytes(
        request.into_body(),
        crate::api_surface::LIMIT_MEDIA_BYTES as usize,
    )
    .await
    {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body-too-large-or-unreadable",
            )
        }
    };
    let upload = match crate::speech::parse_multipart_audio(&content_type, &body) {
        Ok(u) => u,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, &format!("multipart-invalid:{e}")),
    };
    // SECURITY: allow-list of fields (CWE-20).
    if let Some(k) = upload
        .fields
        .keys()
        .find(|k| !ALLOWED_FIELDS.contains(&k.as_str()))
    {
        let k: String = k
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(40)
            .collect();
        return refuse(StatusCode::BAD_REQUEST, &format!("field-unknown:{k}"));
    }
    let input = upload.fields.get("input").cloned().unwrap_or_default();
    if input.trim().is_empty() || input.chars().count() > crate::speech_tts_worker::MAX_TEXT_CHARS {
        return refuse(StatusCode::BAD_REQUEST, "input-length-invalid");
    }
    let speed = match upload.fields.get("speed").map(|s| s.trim().parse::<f64>()) {
        None => 1.0,
        Some(Ok(s)) if s.is_finite() && (0.25..=4.0).contains(&s) => s,
        _ => return refuse(StatusCode::BAD_REQUEST, "speed-out-of-range:0.25..=4.0"),
    };
    let consent_id = upload
        .fields
        .get("consent_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if upload.format != "wav" {
        return refuse(StatusCode::BAD_REQUEST, "reference-must-be-wav");
    }

    // Both workers must be installed; otherwise the honest answer.
    let Some(piper) = crate::speech_tts_worker::discover(&state.models_dir) else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend-unavailable:install a Piper voice and set NEXUS_PIPER_BIN",
        );
    };
    let Some(worker) = vc::discover(&state.models_dir) else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend-unavailable:install voice-clone-knnvc and set NEXUS_VOICE_CLONE_BIN",
        );
    };

    // Both workers run only in their sandbox; say so before any work where this computer has none (CWE-636).
    if !crate::speech_tts_worker::isolation_available() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "isolation-unavailable:voice cloning runs only on Linux on x86_64, where its workers can be isolated",
        );
    }

    // SECURITY: the locked child-safety rule (and the other enabled rules) first.
    if let Err(reason) = crate::media_produce::gate_text(
        &state,
        MediaKind::Voice,
        &input,
        Stage::Prompt,
        "voice-clone",
    )
    .await
    {
        return refuse(StatusCode::FORBIDDEN, &reason);
    }
    // SECURITY: an offered id is checked even when the consent rule is off.
    if let Some(c) = consent_id.as_deref() {
        if !consent_still_valid(&state, c).await {
            return refuse(StatusCode::FORBIDDEN, "consent-invalid-or-revoked");
        }
        // SECURITY (DSV-53): a spoken or signed consent is good for the recording it was given with, and no other.
        let sha = crate::media_provenance::sha256_hex(&upload.bytes);
        let ms = state.media_safety.read().await;
        if let Err(reason) = ms.consents.check_sample(c, &sha) {
            return refuse(StatusCode::FORBIDDEN, &reason);
        }
    }
    if let Err(reason) = crate::media_produce::consent_gate(
        &state,
        "voice-cloning",
        MediaKind::Voice,
        consent_id.as_deref(),
    )
    .await
    {
        return refuse(StatusCode::FORBIDDEN, &reason);
    }

    // SECURITY: bounded decode, duration limits, then a clean re-encode (CWE-20, CWE-400).
    let reference = match crate::speech_asr_candle::decode_wav_to_mono_16k(&upload.bytes) {
        Ok(p) => p,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, &format!("reference-invalid:{e}")),
    };
    if !(vc::MIN_REFERENCE_SECS..=vc::MAX_REFERENCE_SECS).contains(&reference.input_secs) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "reference-duration-out-of-range:3..=60 seconds",
        );
    }
    let reference_wav = pcm16k_wav(&reference.samples);
    drop(upload);

    let started = std::time::Instant::now();
    let dir = state.models_dir.clone();
    let (piper2, worker2, text) = (piper.clone(), worker.clone(), input.clone());
    let converted = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let speech = crate::speech_tts_worker::synthesize(&piper2, &dir, &text, speed)
            .map_err(|e| format!("speech-failed:{e}"))?;
        // The Piper WAV is our own worker's checked output (PCM16 mono); the clone
        // worker resamples it with a band-limited filter (a linear one blurs WavLM features).
        vc::convert(&worker2, &dir, &speech, &reference_wav)
            .map_err(|e| format!("clone-failed:{e}"))
    })
    .await;
    let wav = match converted {
        Ok(Ok(w)) => w,
        Ok(Err(reason)) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, &reason),
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "clone-task-failed"),
    };
    // SECURITY: a consent revoked while the workers ran stops the store.
    if let Some(c) = consent_id.as_deref() {
        if !consent_still_valid(&state, c).await {
            return refuse(StatusCode::FORBIDDEN, "consent-revoked-during-request");
        }
    }
    let record = match crate::media_produce::finish_output(
        &state,
        "speech",
        "wav",
        wav,
        "knn-vc",
        &vc::weights_digest(&worker),
        "knnvc-isolated-worker",
        consent_id.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "output-store-failed"),
    };
    // SECURITY: closes the last race window - a revocation between the check
    // above and the store would otherwise leave this output live (UNX-SEC-18).
    if let Some(c) = consent_id.as_deref() {
        if !consent_still_valid(&state, c).await {
            let _ = crate::media_produce::quarantine_consent_outputs(&state, c, &today_utc()).await;
            return refuse(StatusCode::FORBIDDEN, "consent-revoked-during-request");
        }
    }
    let (dir2, id) = (state.models_dir.clone(), record.id.clone());
    match tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&dir2, &id))
        .await
    {
        Ok(Ok((rec, bytes))) => (
            [
                (header::CONTENT_TYPE, "audio/wav"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            [
                ("x-nexus-output-id", rec.id),
                ("x-nexus-provenance", rec.provenance),
                ("x-nexus-consent-id", consent_id.unwrap_or_default()),
                (
                    "x-nexus-elapsed-ms",
                    started.elapsed().as_millis().to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        _ => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored-output-unreadable",
        ),
    }
}
