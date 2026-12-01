// =============================================================================
// File: crates/nexus-runtime/src/ogec_speech.rs
// Purpose: OGEC-6 HTTP glue for the native text-to-speech engine
//          (`ogec_tts.rs`, Parler-TTS tiny):
//            - `POST /v1/audio/speech` uses it when no Piper worker is
//              installed (whole clip, marked WAV), so the OpenAI-shaped route
//              works with no external process;
//            - `POST /v1/nexus/speech/generate/stream` streams speech as NDJSON
//              (the `ogec_output.rs` envelope: start, chunk lines with clip-clock
//              timestamps, done or error) while it is being generated.
// Inputs:  the text, an optional voice description, seed and temperature from
//          the client; the model folder `<models>/parler-tts-tiny`.
// Outputs: an HTTP response (WAV) or a channel of NDJSON lines; the finished
//          clip is stored, marked and signed through `finish_output`.
// Trust boundary: everything in the request is untrusted.
// Security controls:
//   - OGEC-SR-1 / UNX-SEC-15: the text AND the description pass the content
//     gate (locked child-safety rule, fail closed) before the engine starts;
//     no audio byte leaves before both pass.
//   - CWE-20 / CWE-400: limits checked first (`check_speech_limits`); one
//     synthesis at a time (engine mutex); bounded channel of 8 lines.
//   - OGEC-SR-4: a client that disconnects makes the next send fail, the engine
//     stops at the next chunk, and nothing is stored.
//   - EU AI Act Art. 50 / OGEC-SR-5: the start line says `ai_generated`; the
//     stored WAV carries the provenance mark; raw PCM chunks are unmarked
//     (accepted risk in docs/SECURITY-LOG.md, same as the music stream).
//   - UNX-SEC-18: this engine speaks in a described synthetic voice; it takes
//     no reference audio, so it makes no voice clone and needs no consent.
//   - CWE-532: the text and description are never logged.
// Dependencies: workspace crates only.
// =============================================================================

use std::sync::Arc;

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audio_musicgen_candle::{encode_wav_mono16, StreamPlan, StreamReport};
use crate::media_content_gate::Stage;
use crate::media_produce::{finish_output, gate_text};
use crate::media_safeguards::MediaKind;
use crate::ogec_tts::{self as tts, ParlerTts};
use crate::server::RuntimeAppState;

/// Model name recorded in outputs and the start line.
pub const MODEL_NAME: &str = "parler-tts-tiny-v1";
/// Producer recorded in the provenance mark.
pub const BACKEND: &str = "candle-parler-tts-q8";
/// Streaming plan for the HTTP route (DAC frames of about 11.6 ms): chunks of
/// 20 frames (0.23 s), 10 frames of left context, 3 of lookahead. Measured
/// (plan section 9.6): first audio about 1.2 s, +17-22 % total time, 31-34 dB
/// from the whole clip; more left context only added work (the codec's
/// receptive field is shorter than 20 frames).
pub const STREAM_PLAN: StreamPlan = StreamPlan {
    chunk_frames: 20,
    context_frames: 10,
    lookahead_frames: 3,
};
/// Decoder precision served over HTTP: Q8_0 decoder layers, f32 output heads
/// (about 2.3x faster than f32 with the same Whisper word error rate, 9.6).
pub const PRECISION: crate::ogec_tts::Precision = crate::ogec_tts::Precision::Q8;

/// One speech request after JSON parsing.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SpeechRequest {
    /// The text to speak (1..=600 characters).
    pub input: String,
    /// Optional voice description (at most 300 characters).
    #[serde(default)]
    pub description: Option<String>,
    /// Seed; a random one is drawn when absent.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Sampling temperature 0..=2 (default 1.0, the model's default).
    #[serde(default)]
    pub temperature: Option<f64>,
    /// Upper bound on the speech length in seconds (1..=30, default 30).
    #[serde(default)]
    pub max_seconds: Option<f64>,
    /// MPI-9: open the stream for edits (`append` more text, `describe` a new voice) between sentences; streamed
    /// route only.
    #[serde(default)]
    pub nexus_inject: bool,
}

/// True when the native engine's folder is installed.
pub fn native_installed(state: &RuntimeAppState) -> bool {
    tts::find_parler_dir(&state.models_dir).is_some()
}

/// Range checks, as a named refusal or `None`.
///
/// Security: CWE-20 / CWE-400 allow-list of lengths and ranges.
pub fn check_speech_limits(
    input: &str,
    description: &str,
    temperature: f64,
    max_seconds: f64,
) -> Option<String> {
    if input.trim().is_empty() {
        return Some("input-empty".into());
    }
    if input.chars().count() > tts::MAX_TEXT_CHARS {
        return Some(format!(
            "input-too-long:native voice speaks at most {} characters per request",
            tts::MAX_TEXT_CHARS
        ));
    }
    if description.chars().count() > tts::MAX_DESCRIPTION_CHARS {
        return Some(format!(
            "description-too-long:at most {} characters",
            tts::MAX_DESCRIPTION_CHARS
        ));
    }
    if !temperature.is_finite() || !(0.0..=2.0).contains(&temperature) {
        return Some("sampling-out-of-range:temperature 0..=2".into());
    }
    if !max_seconds.is_finite() || !(1.0..=tts::MAX_SECONDS).contains(&max_seconds) {
        return Some(format!(
            "duration-out-of-range:1..={} seconds",
            tts::MAX_SECONDS
        ));
    }
    None
}

/// Limits, the content gate on the text and the description, and the seed.
async fn precheck(
    state: &Arc<RuntimeAppState>,
    req: &SpeechRequest,
) -> Result<(Vec<String>, u64), (StatusCode, String)> {
    let desc = req.description.clone().unwrap_or_default();
    if let Some(r) = check_speech_limits(
        &req.input,
        &desc,
        req.temperature.unwrap_or(1.0),
        req.max_seconds.unwrap_or(tts::MAX_SECONDS),
    ) {
        return Err((StatusCode::BAD_REQUEST, r));
    }
    // SECURITY: OGEC-SR-1 - both texts are gated before the engine runs.
    let mut checked_by = gate_text(
        state,
        MediaKind::Voice,
        &req.input,
        Stage::Prompt,
        "speech-native",
    )
    .await
    .map_err(|r| (StatusCode::FORBIDDEN, r))?;
    if !desc.trim().is_empty() {
        let more = gate_text(
            state,
            MediaKind::Voice,
            &desc,
            Stage::Prompt,
            "speech-native",
        )
        .await
        .map_err(|r| (StatusCode::FORBIDDEN, r))?;
        for c in more {
            if !checked_by.contains(&c) {
                checked_by.push(c);
            }
        }
    }
    let seed = match req.seed {
        Some(s) => s,
        None => {
            let mut b = [0u8; 8];
            // SECURITY: OS CSPRNG for the default seed (not a secret, but unpredictable).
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

/// Runs the engine on a blocking thread under the engine mutex.
/// `on_chunk` returning false cancels. Returns the samples (all chunks
/// joined), the weights hash and the report.
///
/// MPI-9: with `edits`, after each sentence (one engine run) the mailbox is
/// read: `describe` edits change the voice description and `append` edits are
/// spoken next, in the same stream. Chunks keep one clip clock (offsets and
/// frames continue across sentences) and only the very last chunk is marked
/// `last`, so a client sees one continuous clip. Edit texts were gated by the
/// inject route; their count is bounded there (`MAX_EDITS_PER_STREAM`).
///
/// OGEC-5: `cancel`, when given, is installed on the engine for this run and
/// checked before every decoder step; every run installs its own value (or
/// `None`), so a flag left set by an earlier run never stops a later one.
#[allow(clippy::too_many_arguments)]
fn run_engine(
    state: &RuntimeAppState,
    dir: &std::path::Path,
    req: &SpeechRequest,
    seed: u64,
    plan: StreamPlan,
    on_chunk: &mut dyn FnMut(&crate::audio_musicgen_candle::AudioChunk) -> bool,
    edits: Option<&crate::media_inject::MediaMailbox>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(Vec<i16>, String, StreamReport), String> {
    use crate::media_inject::EditKind;
    // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
    let _in_use = state
        .generator_use
        .touch_guard(crate::ogec_lazy::Kind::Speech);
    let mut slot = state
        .speech_engine
        .lock()
        .map_err(|_| "engine-lock-poisoned".to_string())?;
    if slot.is_none() {
        *slot = Some(ParlerTts::load_with(dir, PRECISION)?);
    }
    let engine = slot.as_mut().ok_or("engine-missing")?;
    // SECURITY: CWE-400 - this run's own cancel flag; replaces any earlier one.
    engine.set_cancel_flag(cancel);
    let mut all: Vec<i16> = Vec::new();
    let mut text = req.input.clone();
    let mut description = req.description.clone().unwrap_or_default();
    let mut total = StreamReport::default();
    let (mut frame_base, mut sample_base) = (0usize, 0usize);
    // The previous sentence's final chunk, held until we know whether another sentence follows.
    let mut held: Option<crate::audio_musicgen_candle::AudioChunk> = None;
    let mut sentence = 0u64;
    loop {
        let mut stop = false;
        let rep = engine.generate_streaming(
            &text,
            &description,
            // Each sentence gets its own seed from the request's seed (deterministic, never reused).
            seed.wrapping_add(sentence),
            req.temperature.unwrap_or(1.0),
            req.max_seconds.unwrap_or(tts::MAX_SECONDS),
            plan,
            &mut |mut c| {
                c.first_frame += frame_base;
                c.sample_offset += sample_base;
                all.extend_from_slice(&c.samples);
                if let Some(h) = held.take() {
                    if !on_chunk(&h) {
                        stop = true;
                        return false;
                    }
                }
                if c.last && edits.is_some() {
                    held = Some(c);
                    return true;
                }
                let go = on_chunk(&c);
                stop |= !go;
                go
            },
        )?;
        total.first_chunk_ms = total.first_chunk_ms.or(rep.first_chunk_ms);
        total.total_ms += rep.total_ms;
        total.chunks += rep.chunks;
        total.decoder_steps += rep.decoder_steps;
        if rep.cancelled || stop {
            total.cancelled = true;
            break;
        }
        sample_base = all.len();
        frame_base = sample_base.div_ceil(tts::SAMPLES_PER_FRAME);
        // MPI-9: read edits between sentences.
        let mut next: Option<String> = None;
        if let Some(m) = edits {
            while let Some(e) = m.take() {
                match e.kind {
                    EditKind::Describe => {
                        description = e.text;
                        m.record_applied(EditKind::Describe, "sample", sample_base);
                    }
                    EditKind::Append => {
                        m.record_applied(EditKind::Append, "sample", sample_base);
                        next = Some(e.text);
                        break;
                    }
                    // Not accepted for speech by the route; ignored defensively.
                    EditKind::Prompt => {}
                }
            }
        }
        match next {
            Some(t) => {
                if let Some(mut h) = held.take() {
                    h.last = false;
                    if !on_chunk(&h) {
                        total.cancelled = true;
                        break;
                    }
                }
                text = t;
                sentence += 1;
            }
            None => {
                if let Some(h) = held.take() {
                    if !on_chunk(&h) {
                        total.cancelled = true;
                    }
                }
                break;
            }
        }
    }
    Ok((all, engine.model_sha256.clone(), total))
}

fn openai_err(status: StatusCode, msg: &str, code: &str) -> Response {
    (status, Json(crate::speech::openai_error(msg, code))).into_response()
}

/// `POST /v1/audio/speech` on the native engine (used when no Piper worker
/// is installed). `None` when the native model is not installed either.
/// Only `wav`, voice `default` and speed 1.0 are served (the model has no
/// speed control); other values are named 400s.
pub async fn synthesize_native(
    state: &Arc<RuntimeAppState>,
    input: &str,
    voice: &str,
    speed: f64,
    response_format: &str,
) -> Option<Response> {
    let dir = tts::find_parler_dir(&state.models_dir)?;
    if response_format != "wav" {
        return Some(openai_err(
            StatusCode::BAD_REQUEST,
            "response-format-unsupported:this backend writes wav only; send response_format wav",
            "invalid-parameter",
        ));
    }
    if voice != "default" {
        return Some(openai_err(
            StatusCode::BAD_REQUEST,
            "voice-unknown:the native voice is default",
            "invalid-parameter",
        ));
    }
    if (speed - 1.0).abs() > 1e-9 {
        return Some(openai_err(
            StatusCode::BAD_REQUEST,
            "speed-unsupported:the native voice speaks at speed 1.0 only",
            "invalid-parameter",
        ));
    }
    let req = SpeechRequest {
        input: input.to_string(),
        description: None,
        seed: None,
        temperature: None,
        max_seconds: None,
        nexus_inject: false,
    };
    let (_checked_by, seed) = match precheck(state, &req).await {
        Ok(v) => v,
        Err((StatusCode::FORBIDDEN, r)) => {
            return Some(openai_err(StatusCode::FORBIDDEN, &r, "content-blocked"))
        }
        Err((s, r)) => return Some(openai_err(s, &r, "invalid-parameter")),
    };
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        run_engine(
            &st,
            &dir,
            &req,
            seed,
            StreamPlan::whole_clip(),
            &mut |_| true,
            None,
            None,
        )
    })
    .await;
    let (samples, sha) = match res {
        Ok(Ok((s, sha, _))) => (s, sha),
        Ok(Err(e)) => {
            return Some(openai_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("speech synthesis failed:{e}"),
                "backend-error",
            ))
        }
        Err(_) => {
            return Some(openai_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "speech synthesis task failed",
                "internal-error",
            ))
        }
    };
    let wav = encode_wav_mono16(&samples, tts::SAMPLE_RATE);
    let record =
        match finish_output(state, "speech", "wav", wav, MODEL_NAME, &sha, BACKEND, None).await {
            Ok(r) => r,
            Err(_) => {
                return Some(openai_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the audio could not be stored",
                    "internal-error",
                ))
            }
        };
    let (dir2, id) = (state.models_dir.clone(), record.id.clone());
    match tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&dir2, &id))
        .await
    {
        Ok(Ok((rec, bytes))) => Some(
            (
                [
                    (header::CONTENT_TYPE, "audio/wav"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                [
                    ("x-nexus-output-id", rec.id),
                    ("x-nexus-provenance", rec.provenance),
                ],
                bytes,
            )
                .into_response(),
        ),
        _ => Some(openai_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the stored audio could not be read back",
            "internal-error",
        )),
    }
}

/// Streamed speech (`POST /v1/nexus/speech/generate/stream`). Checks run
/// first; then NDJSON lines arrive on the returned channel while the engine
/// is still generating. `None` when the native model is not installed.
pub async fn speech_stream(
    state: &Arc<RuntimeAppState>,
    req: SpeechRequest,
) -> Option<
    Result<
        tokio::sync::mpsc::Receiver<Result<String, std::convert::Infallible>>,
        (StatusCode, String),
    >,
> {
    let dir = tts::find_parler_dir(&state.models_dir)?;
    let (checked_by, seed) = match precheck(state, &req).await {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    // MPI-9: register the stream for edits before the first line, so the id can go on it.
    let edits = if req.nexus_inject {
        match crate::media_inject::MediaInjectRegistry::register(
            state,
            MediaKind::Voice,
            crate::media_inject::SPEECH_EDITS,
        ) {
            Ok(v) => Some(v),
            Err(r) => return Some(Err((StatusCode::SERVICE_UNAVAILABLE, r))),
        }
    } else {
        None
    };
    // CWE-400: a bounded channel; a slow client holds the engine at most 8 lines ahead.
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let mut start =
        crate::ogec_output::audio_start_line(tts::SAMPLE_RATE, seed, MODEL_NAME, &checked_by);
    if let Some((id, _, _)) = &edits {
        // SECURITY: the capability id goes only to this client, on its own stream (CWE-639).
        start = crate::media_inject::start_line_with_inject(
            &start,
            id,
            crate::media_inject::SPEECH_EDITS,
        );
    }
    let _ = tx.send(Ok(start)).await;
    let mailbox = edits.as_ref().map(|(_, m, _)| m.clone());
    let st = state.clone();
    tokio::spawn(async move {
        // The edit id stops working when this task ends (CWE-613).
        let _edit_guard = edits;
        let mb = mailbox.clone();
        let txb = tx.clone();
        let st2 = st.clone();
        // OGEC-5: when the client closes the stream (barge-in on the client,
        // or it simply left), the receiver drops and `closed()` resolves;
        // the flag then stops the engine before its next decoder step
        // instead of at the next chunk (about 1.2 s later on CPU).
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (watch_tx, watch_flag) = (tx.clone(), cancel.clone());
        let watcher = tokio::spawn(async move {
            watch_tx.closed().await;
            watch_flag.store(true, std::sync::atomic::Ordering::Release);
        });
        let res = tokio::task::spawn_blocking(move || {
            let mut seq = 0u64;
            run_engine(
                &st2,
                &dir,
                &req,
                seed,
                STREAM_PLAN,
                &mut |c| {
                    let line = crate::ogec_output::audio_chunk_line(seq, c, tts::SAMPLE_RATE);
                    seq += 1;
                    // SECURITY: OGEC-SR-4 - a failed send means the client left: stop.
                    txb.blocking_send(Ok(line)).is_ok()
                },
                mb.as_ref(),
                Some(cancel),
            )
        })
        .await;
        // The run is over; the watcher holds a sender clone, so end it.
        watcher.abort();
        let (samples, sha, rep) = match res {
            Ok(Ok(v)) if !v.2.cancelled => v,
            // Client left: the engine stopped at the next chunk; nothing is stored.
            Ok(Ok(_)) => return,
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
        if samples.is_empty() {
            let _ = tx
                .send(Ok(crate::ogec_output::error_line("generation-empty")))
                .await;
            return;
        }
        let wav = encode_wav_mono16(&samples, tts::SAMPLE_RATE);
        match finish_output(&st, "speech", "wav", wav, MODEL_NAME, &sha, BACKEND, None).await {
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
    fn speech_limits_are_named() {
        assert!(check_speech_limits("Hello.", "", 1.0, 30.0).is_none());
        assert_eq!(
            check_speech_limits("  ", "", 1.0, 30.0).unwrap(),
            "input-empty"
        );
        assert!(check_speech_limits(&"a".repeat(601), "", 1.0, 30.0)
            .unwrap()
            .starts_with("input-too-long"));
        assert!(check_speech_limits("hi", &"d".repeat(301), 1.0, 30.0)
            .unwrap()
            .starts_with("description-too-long"));
        assert!(check_speech_limits("hi", "", 2.5, 30.0)
            .unwrap()
            .starts_with("sampling-out-of-range"));
        assert!(check_speech_limits("hi", "", f64::NAN, 30.0)
            .unwrap()
            .starts_with("sampling-out-of-range"));
        assert!(check_speech_limits("hi", "", 1.0, 0.5)
            .unwrap()
            .starts_with("duration-out-of-range"));
        assert!(check_speech_limits("hi", "", 1.0, 31.0)
            .unwrap()
            .starts_with("duration-out-of-range"));
        assert!(check_speech_limits("hi", "", 1.0, f64::INFINITY)
            .unwrap()
            .starts_with("duration-out-of-range"));
    }

    #[test]
    fn the_stream_plan_is_valid() {
        STREAM_PLAN.validate().unwrap();
    }
}
