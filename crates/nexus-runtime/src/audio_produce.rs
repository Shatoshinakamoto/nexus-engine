// =============================================================================
// File: crates/nexus-runtime/src/audio_produce.rs
// Purpose: Connects `POST /v1/nexus/audio/generate` (task `text-to-audio`) to the
//          real MusicGen small backend (`audio_musicgen_candle.rs`): consent check,
//          prompt gate, generation, WAV encoding, provenance mark, stored and
//          consent-linked output.
// Inputs:  The validated request fields and the installed model folder.
// Outputs: A stored, marked WAV and its record, or a named refusal; `None` when no
//          MusicGen folder is installed (the caller keeps the honest refusal).
// Trust boundary: prompt, duration, seed, temperature, top-k and consent id come
//          from the client.
// Security controls:
//   - UNX-SEC-15: the prompt passes the gate (locked child-safety rule, switchable
//     intimate rule) BEFORE the model runs.
//   - The output is instrumental music with no intelligible words, so there is no
//     second text check; the limit is documented (docs/features/real-media-production.md).
//   - UNX-SEC-18: an offered consent id must be valid; the output is linked to it.
//   - EU AI Act Art. 50: `finish_output` embeds the signed mark in the WAV.
//   - CWE-400: one generation at a time (engine mutex), duration 1 to 30 s.
//   - A blocked prompt stores nothing; the log names the rule and stage only (CWE-532).
// Dependencies: workspace crates only.
// =============================================================================

use std::sync::Arc;

use axum::http::StatusCode;

use crate::audio_musicgen_candle::{self as mg, MusicGen};
use crate::media_content_gate::Stage;
use crate::media_output_registry::OutputRecord;
use crate::media_produce::{consent_gate, finish_output, gate_text};
use crate::media_safeguards::{ConsentScope, MediaKind};
use crate::server::RuntimeAppState;

/// What the client asked for.
pub struct AudioRequest {
    pub prompt: String,
    pub seconds: f64,
    pub seed: Option<u64>,
    pub temperature: f32,
    pub top_k: usize,
    pub consent_id: Option<String>,
}

/// A finished clip.
pub struct AudioOut {
    pub record: OutputRecord,
    /// The marked WAV bytes as stored.
    pub wav: Vec<u8>,
    pub seed: u64,
    pub checked_by: Vec<String>,
}

/// True when a MusicGen folder is installed.
pub fn backend_installed(state: &RuntimeAppState) -> bool {
    mg::find_musicgen_dir(&state.models_dir).is_some()
}

/// Range checks, as a named refusal or `None`.
pub fn check_limits(prompt: &str, seconds: f64, temperature: f32, top_k: usize) -> Option<String> {
    if prompt.trim().is_empty() || prompt.chars().count() > 1000 {
        return Some("prompt-length-invalid".into());
    }
    if !seconds.is_finite() || !(mg::MIN_SECONDS..=mg::MAX_SECONDS).contains(&seconds) {
        return Some(format!(
            "duration-out-of-range:{}..={} seconds",
            mg::MIN_SECONDS,
            mg::MAX_SECONDS
        ));
    }
    if !(0.0..=2.0).contains(&temperature) || top_k == 0 || top_k > 500 {
        return Some("sampling-out-of-range:temperature 0..=2, top_k 1..=500".into());
    }
    None
}

/// Runs the whole pipeline. `None` when no backend is installed.
pub async fn produce_audio(
    state: &Arc<RuntimeAppState>,
    req: AudioRequest,
) -> Option<Result<AudioOut, (StatusCode, String)>> {
    let dir = mg::find_musicgen_dir(&state.models_dir)?;
    Some(run(state, dir, req).await)
}

async fn run(
    state: &Arc<RuntimeAppState>,
    dir: std::path::PathBuf,
    req: AudioRequest,
) -> Result<AudioOut, (StatusCode, String)> {
    if let Some(r) = check_limits(&req.prompt, req.seconds, req.temperature, req.top_k) {
        return Err((StatusCode::BAD_REQUEST, r));
    }
    if let Some(c) = req.consent_id.as_deref() {
        let ms = state.media_safety.read().await;
        if ms.consents.check(c, ConsentScope::VoiceCloning).is_err()
            && ms.consents.check(c, ConsentScope::FaceIdentity).is_err()
        {
            return Err((StatusCode::FORBIDDEN, "consent-invalid-or-revoked".into()));
        }
    }
    consent_gate(
        state,
        "audio-generate",
        MediaKind::Voice,
        req.consent_id.as_deref(),
    )
    .await
    .map_err(|e| (StatusCode::FORBIDDEN, e))?;
    let checked_by = gate_text(
        state,
        MediaKind::Voice,
        &req.prompt,
        Stage::Prompt,
        "production-audio",
    )
    .await
    .map_err(|r| (StatusCode::FORBIDDEN, r))?;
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
    let (prompt, secs, temp, top_k) = (req.prompt.clone(), req.seconds, req.temperature, req.top_k);
    let (samples, model_sha) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<i16>, String), String> {
            let mut slot = st
                .audio_engine
                .lock()
                .map_err(|_| "engine-lock-poisoned".to_string())?;
            if slot.is_none() {
                *slot = Some(MusicGen::load(&dir)?);
            }
            let engine = slot.as_mut().ok_or("engine-missing")?;
            let s = engine.generate(&prompt, secs, seed, temp, top_k)?;
            Ok((s, engine.model_sha256.clone()))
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
    let wav = mg::encode_wav_mono16(&samples, mg::SAMPLE_RATE);
    let record = finish_output(
        state,
        "audio",
        "wav",
        wav,
        "musicgen-small",
        &model_sha,
        "candle-musicgen",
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
    Ok(AudioOut {
        record,
        wav: stored,
        seed,
        checked_by,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_named() {
        assert!(check_limits("calm piano", 10.0, 1.0, 250).is_none());
        assert!(check_limits("", 10.0, 1.0, 250)
            .unwrap()
            .starts_with("prompt-length-invalid"));
        assert!(check_limits("x", 0.5, 1.0, 250)
            .unwrap()
            .starts_with("duration-out-of-range"));
        assert!(check_limits("x", 31.0, 1.0, 250)
            .unwrap()
            .starts_with("duration-out-of-range"));
        assert!(check_limits("x", f64::NAN, 1.0, 250)
            .unwrap()
            .starts_with("duration-out-of-range"));
        assert!(check_limits("x", 5.0, 3.0, 250)
            .unwrap()
            .starts_with("sampling-out-of-range"));
        assert!(check_limits("x", 5.0, 1.0, 0)
            .unwrap()
            .starts_with("sampling-out-of-range"));
        assert!(check_limits(&"x".repeat(1001), 5.0, 1.0, 250).is_some());
    }
}
