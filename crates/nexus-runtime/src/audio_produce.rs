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
    /// MPI-8: open the stream for prompt edits (`/v1/nexus/media/{id}/inject`); streamed route only.
    pub nexus_inject: bool,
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

/// Checks shared by the whole-clip and the streamed route: limits, consent,
/// the prompt gate (before the model runs), and the seed. Returns the gate's
/// `checked_by` list and the seed.
async fn precheck(
    state: &Arc<RuntimeAppState>,
    req: &AudioRequest,
) -> Result<(Vec<String>, u64), (StatusCode, String)> {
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
    Ok((checked_by, seed))
}

async fn run(
    state: &Arc<RuntimeAppState>,
    dir: std::path::PathBuf,
    req: AudioRequest,
) -> Result<AudioOut, (StatusCode, String)> {
    let (checked_by, seed) = precheck(state, &req).await?;
    let st = state.clone();
    let (prompt, secs, temp, top_k) = (req.prompt.clone(), req.seconds, req.temperature, req.top_k);
    let (samples, model_sha) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<i16>, String), String> {
            // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
            let _in_use = st.generator_use.touch_guard(crate::ogec_lazy::Kind::Music);
            let mut slot = st
                .audio_engine
                .lock()
                .map_err(|_| "engine-lock-poisoned".to_string())?;
            if slot.is_none() {
                // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
                crate::licence_gate::enforce_media("music-model", &dir, &[])?;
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
            crate::licence_gate::media_answer(&e).unwrap_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("generation-failed:{e}"),
                )
            })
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

/// OGEC-3 / OGEC-4 default streaming plan: 0.5 s chunks, 2 s of already-sent
/// frames decoded again on the left, 0.1 s lookahead (measured 27-28 dB
/// against the one-shot decode, HistoryTest run 2026-12-01_031251Z).
pub const STREAM_PLAN: mg::StreamPlan = mg::StreamPlan {
    chunk_frames: 25,
    context_frames: 100,
    lookahead_frames: 5,
};

/// Streamed text-to-music (`POST /v1/nexus/audio/generate/stream`): the same
/// checks as the whole-clip route run first (limits, consent, prompt gate);
/// then NDJSON lines (see `ogec_output.rs`) arrive on the returned channel
/// while MusicGen is still generating. When the client goes away the send
/// fails, generation stops at the next chunk and nothing is stored. A
/// finished stream is stored and marked exactly like the whole-clip route
/// and announced in the `done` line.
///
/// Returns `None` when no MusicGen folder is installed.
///
/// Security: OGEC-SR-1 (audio only from a gated prompt), OGEC-SR-4 (cancel
/// stops work, nothing generated after the cancel is sent), CWE-400 (bounded
/// channel of 8 lines, one generation at a time through the engine mutex).
pub async fn produce_audio_stream(
    state: &Arc<RuntimeAppState>,
    req: AudioRequest,
) -> Option<
    Result<
        tokio::sync::mpsc::Receiver<Result<String, std::convert::Infallible>>,
        (StatusCode, String),
    >,
> {
    let dir = mg::find_musicgen_dir(&state.models_dir)?;
    let (checked_by, seed) = match precheck(state, &req).await {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    // MPI-8: register the stream for prompt edits before the first line, so the id can go on it.
    let edits = if req.nexus_inject {
        match crate::media_inject::MediaInjectRegistry::register(
            state,
            MediaKind::Voice,
            crate::media_inject::MUSIC_EDITS,
        ) {
            Ok(v) => Some(v),
            Err(r) => return Some(Err((StatusCode::SERVICE_UNAVAILABLE, r))),
        }
    } else {
        None
    };
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let mut start =
        crate::ogec_output::audio_start_line(mg::SAMPLE_RATE, seed, "musicgen-small", &checked_by);
    if let Some((id, _, _)) = &edits {
        // SECURITY: the capability id goes only to this client, on its own stream (CWE-639).
        start = crate::media_inject::start_line_with_inject(
            &start,
            id,
            crate::media_inject::MUSIC_EDITS,
        );
    }
    let _ = tx.send(Ok(start)).await;
    let mailbox = edits.as_ref().map(|(_, m, _)| m.clone());
    let st = state.clone();
    tokio::spawn(async move {
        // The edit id stops working when this task ends (CWE-613).
        let _edit_guard = edits;
        let txb = tx.clone();
        let st2 = st.clone();
        let (prompt, secs, temp, top_k) =
            (req.prompt.clone(), req.seconds, req.temperature, req.top_k);
        let mb = mailbox.clone();
        let res = tokio::task::spawn_blocking(
            move || -> Result<Option<(Vec<i16>, String, mg::StreamReport)>, String> {
                // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
                let _in_use = st2.generator_use.touch_guard(crate::ogec_lazy::Kind::Music);
                let mut slot = st2
                    .audio_engine
                    .lock()
                    .map_err(|_| "engine-lock-poisoned".to_string())?;
                if slot.is_none() {
                    // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
                    crate::licence_gate::enforce_media("music-model", &dir, &[])?;
                    *slot = Some(MusicGen::load(&dir)?);
                }
                let engine = slot.as_mut().ok_or("engine-missing")?;
                let mut all: Vec<i16> = Vec::new();
                let mut seq = 0u64;
                let mut on_chunk = |c: mg::AudioChunk| {
                    all.extend_from_slice(&c.samples);
                    let line = crate::ogec_output::audio_chunk_line(seq, &c, mg::SAMPLE_RATE);
                    seq += 1;
                    // A failed send means the client left: stop generating (OGEC-SR-4).
                    txb.blocking_send(Ok(line)).is_ok()
                };
                // MPI-8: queued prompt edits (already gated by the inject route) switch the conditioning at the next
                // decoder step; where they entered is recorded in 20 ms frames.
                let mut next_prompt = |frame: usize| {
                    let p = mb.as_ref()?.take_latest_prompt()?;
                    if let Some(m) = &mb {
                        m.record_applied(crate::media_inject::EditKind::Prompt, "frame", frame);
                    }
                    Some(p)
                };
                let rep = engine.generate_streaming_with_edits(
                    &prompt,
                    secs,
                    seed,
                    temp,
                    top_k,
                    STREAM_PLAN,
                    &mut on_chunk,
                    &mut next_prompt,
                )?;
                if rep.cancelled {
                    return Ok(None);
                }
                Ok(Some((all, engine.model_sha256.clone(), rep)))
            },
        )
        .await;
        let (samples, model_sha, rep) = match res {
            Ok(Ok(Some(v))) => v,
            Ok(Ok(None)) => {
                // Client disconnected: generation stopped at the next chunk and
                // nothing is stored (a partial clip is never kept or logged).
                return;
            }
            Ok(Err(e)) => {
                let _ = tx
                    .send(Ok(crate::ogec_output::error_line(&format!(
                        "generation-failed:{e}"
                    ))))
                    .await;
                return;
            }
            Err(_) => {
                let _ = tx
                    .send(Ok(crate::ogec_output::error_line("generation-task-failed")))
                    .await;
                return;
            }
        };
        let wav = mg::encode_wav_mono16(&samples, mg::SAMPLE_RATE);
        match finish_output(
            &st,
            "audio",
            "wav",
            wav,
            "musicgen-small",
            &model_sha,
            "candle-musicgen",
            req.consent_id.as_deref(),
        )
        .await
        {
            Ok(record) => {
                let report = serde_json::to_value(&rep).unwrap_or(serde_json::Value::Null);
                let out = serde_json::to_value(&record).unwrap_or(serde_json::Value::Null);
                let mut done = crate::ogec_output::done_line(out, report);
                if let Some(m) = &mailbox {
                    done = crate::media_inject::done_line_with_edits(&done, m);
                }
                let _ = tx.send(Ok(done)).await;
            }
            Err(e) => {
                let _ = tx.send(Ok(crate::ogec_output::error_line(&e))).await;
            }
        }
    });
    Some(Ok(rx))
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
