// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-532, CWE-639, CWE-613 (cited in the comments below).
//
// File: crates/nexus-runtime/src/ogec_speech.rs
// Purpose: OGEC-6 HTTP glue for the native text-to-speech engines: the fast
//          VITS voice (`ogec_vits.rs`, OGEC-6c, used by default when
//          installed) and Parler-TTS tiny (`ogec_tts.rs`, used when the request
//          describes a voice, or asks for `engine: "parler"`):
//            - `POST /v1/audio/speech` uses it when no Piper worker is
//              installed (whole clip, marked WAV), so the OpenAI-shaped route
//              works with no external process;
//            - `POST /v1/nexus/speech/generate/stream` streams speech as NDJSON
//              (the `ogec_output.rs` envelope: start, chunk lines with clip-clock
//              timestamps, done or error) while it is being generated.
// Inputs:  the text, an optional voice description, engine, speed, seed and
//          temperature from the client; the model folders
//          `<models>/vits-ljs` and/or `<models>/parler-tts-tiny`.
// Outputs: an HTTP response (WAV) or a channel of NDJSON lines; the finished
//          clip is stored, marked and signed through `finish_output`.
// Trust boundary: everything in the request is untrusted.
// Security controls:
//   - OGEC-SR-1 / UNX-SEC-15: the text AND the description pass the content
//     gate (locked child-safety rule, fail closed) before the engine starts;
//     no audio byte leaves before both pass.
//   - CWE-20 / CWE-400: limits checked first (`check_speech_limits`,
//     `choose_engine`); one synthesis at a time per engine (engine mutex);
//     bounded channel of 8 lines; `max_seconds` cuts VITS output too.
//   - CWE-20: `engine` is an allow-list (auto, vits, parler); `speed` 0.5..=2
//     (VITS only); a description sent to an engine that cannot use it is a
//     named refusal, never silently dropped.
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
/// OGEC-6c VITS voice: model name and producer for the provenance mark.
pub const VITS_MODEL_NAME: &str = "vits-ljs";
pub const VITS_BACKEND: &str = "candle-vits-f32";

/// The engine that serves one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeechEngine {
    /// VITS (vits-ljs): fast, one fixed voice, speed control (OGEC-6c).
    Vits,
    /// Parler-TTS tiny: slower, voice set by a text description (OGEC-6).
    Parler,
}

/// Pick the engine (CWE-20 allow-list). `Ok(None)` when no native engine is
/// installed at all.
///
/// `auto` (the default): a request with a voice description goes to Parler;
/// any other request goes to VITS when it is installed (about 12x faster and a
/// lower word error rate, plan section 9.14), else to Parler.
pub fn choose_engine(
    models_dir: &std::path::Path,
    req: &SpeechRequest,
) -> Result<Option<(SpeechEngine, std::path::PathBuf)>, (StatusCode, String)> {
    let vits = crate::ogec_vits::find_vits_text_dir(models_dir);
    let parler = tts::find_parler_dir(models_dir);
    if vits.is_none() && parler.is_none() {
        return Ok(None);
    }
    let described = req
        .description
        .as_deref()
        .is_some_and(|d| !d.trim().is_empty());
    let speed = req.speed.unwrap_or(1.0);
    if !speed.is_finite() || !(0.5..=2.0).contains(&speed) {
        return Err((StatusCode::BAD_REQUEST, "speed-out-of-range:0.5..=2".into()));
    }
    let want = req.engine.as_deref().unwrap_or("auto");
    let pick = match want {
        "vits" => SpeechEngine::Vits,
        "parler" => SpeechEngine::Parler,
        "auto" if described => SpeechEngine::Parler,
        "auto" if vits.is_some() => SpeechEngine::Vits,
        "auto" => SpeechEngine::Parler,
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "engine-unknown:send auto, vits or parler".into(),
            ))
        }
    };
    match pick {
        SpeechEngine::Vits => {
            if described {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "description-unsupported:the vits voice is fixed; leave description empty or use engine parler".into(),
                ));
            }
            let dir = vits.ok_or((
                StatusCode::SERVICE_UNAVAILABLE,
                "backend-unavailable:install vits-ljs with scripts/real/fetch_models.py"
                    .to_string(),
            ))?;
            Ok(Some((SpeechEngine::Vits, dir)))
        }
        SpeechEngine::Parler => {
            if (speed - 1.0).abs() > 1e-9 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "speed-unsupported:parler speaks at speed 1.0 only; use engine vits".into(),
                ));
            }
            let dir = parler.ok_or((
                StatusCode::SERVICE_UNAVAILABLE,
                if described {
                    "backend-unavailable:a voice description needs parler-tts-tiny; install it with scripts/real/fetch_models.py"
                } else {
                    "backend-unavailable:install parler-tts-tiny with scripts/real/fetch_models.py"
                }
                .to_string(),
            ))?;
            Ok(Some((SpeechEngine::Parler, dir)))
        }
    }
}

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
    /// route only. The VITS voice applies `append` edits; it ignores `describe` (fixed voice).
    #[serde(default)]
    pub nexus_inject: bool,
    /// OGEC-6c: `auto` (default), `vits` or `parler` (see `choose_engine`).
    #[serde(default)]
    pub engine: Option<String>,
    /// OGEC-6c: speaking rate 0.5..=2 (default 1; VITS only).
    #[serde(default)]
    pub speed: Option<f64>,
}

/// True when a native engine's folder is installed.
pub fn native_installed(state: &RuntimeAppState) -> bool {
    tts::find_parler_dir(&state.models_dir).is_some()
        || crate::ogec_vits::find_vits_text_dir(&state.models_dir).is_some()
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
        // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
        crate::licence_gate::enforce_media("speech-model", dir, &[])?;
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

/// OGEC-6c: the VITS voice on a blocking thread under its mutex, with the
/// same chunk envelope, clip clock, MPI-9 `append` edits, cancel flag and
/// `last` marking as `run_engine`. Samples are converted to 16-bit PCM at
/// 22.05 kHz. `temperature` scales both noise scales (1.0 = the model's
/// defaults, 0 = repeatable flat delivery); `max_seconds` cuts the output.
#[allow(clippy::too_many_arguments)]
fn run_vits(
    state: &RuntimeAppState,
    dir: &std::path::Path,
    req: &SpeechRequest,
    seed: u64,
    plan: crate::ogec_vits::VitsPlan,
    on_chunk: &mut dyn FnMut(&crate::audio_musicgen_candle::AudioChunk) -> bool,
    edits: Option<&crate::media_inject::MediaMailbox>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(Vec<i16>, String, StreamReport), String> {
    use crate::audio_musicgen_candle::AudioChunk;
    use crate::media_inject::EditKind;
    use crate::ogec_vits as v;
    // OGEC-7: marks the engine in use now and when this request ends (idle release timer).
    let _in_use = state
        .generator_use
        .touch_guard(crate::ogec_lazy::Kind::Speech);
    let mut slot = state
        .vits_engine
        .lock()
        .map_err(|_| "engine-lock-poisoned".to_string())?;
    if slot.is_none() {
        // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
        crate::licence_gate::enforce_media("speech-model", dir, &[])?;
        *slot = Some(v::VitsTts::load(dir)?);
    }
    let engine = slot.as_mut().ok_or("engine-missing")?;
    // SECURITY: CWE-400 - this run's own cancel flag; replaces any earlier one.
    engine.set_cancel_flag(cancel);
    let temp = req.temperature.unwrap_or(1.0);
    let settings = v::VitsSettings {
        noise: (v::DEFAULT_NOISE * temp).min(1.5),
        noise_duration: (v::DEFAULT_NOISE_DURATION * temp).min(1.5),
        rate: req.speed.unwrap_or(1.0),
        seed,
    };
    // SECURITY: CWE-400 - the request's own length cap (1..=30 s, checked in precheck).
    let cap = (req.max_seconds.unwrap_or(v::MAX_SECONDS) * v::SAMPLE_RATE as f64) as usize;
    let started = std::time::Instant::now();
    let mut all: Vec<i16> = Vec::new();
    let mut total = StreamReport::default();
    let mut text = req.input.clone();
    let mut sentence = 0u64;
    // The previous text's final chunk, held until we know whether an edit follows.
    let mut held: Option<AudioChunk> = None;
    let mut frames_out = 0usize;
    loop {
        let mut stop = false;
        let mut capped = false;
        let rep = engine.synthesize_text_streaming(
            &text,
            // Each appended text gets its own seed range from the request's seed.
            &v::VitsSettings {
                seed: settings.seed.wrapping_add(sentence << 32),
                ..settings
            },
            &plan,
            &mut |piece, last| {
                let room = cap.saturating_sub(all.len());
                let take = piece.len().min(room);
                let samples: Vec<i16> = piece[..take]
                    .iter()
                    .map(|&x| (x.clamp(-1.0, 1.0) * 32767.0).round() as i16)
                    .collect();
                let hit_cap = all.len() + take >= cap;
                let c = AudioChunk {
                    first_frame: frames_out,
                    sample_offset: all.len(),
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    last: last || hit_cap,
                    samples,
                };
                frames_out += take.div_ceil(v::SAMPLES_PER_FRAME);
                all.extend_from_slice(&c.samples);
                if let Some(h) = held.take() {
                    if !on_chunk(&h) {
                        stop = true;
                        return false;
                    }
                }
                if hit_cap {
                    // The length cap ends the clip: this chunk is the last one.
                    capped = true;
                    stop |= !on_chunk(&c);
                    return false;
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
        if total.first_chunk_ms.is_none() && rep.chunks > 0 {
            total.first_chunk_ms = Some(rep.first_chunk_s * 1000.0);
        }
        total.total_ms = started.elapsed().as_secs_f64() * 1000.0;
        total.chunks += rep.chunks;
        if stop || (rep.cancelled && !capped) {
            total.cancelled = true;
            break;
        }
        if capped {
            break;
        }
        // MPI-9: read edits between texts (`describe` has no effect on a fixed voice).
        let mut next: Option<String> = None;
        if let Some(m) = edits {
            while let Some(e) = m.take() {
                if e.kind == EditKind::Append {
                    m.record_applied(EditKind::Append, "sample", all.len());
                    next = Some(e.text);
                    break;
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

/// Model name, producer and sample rate recorded for an engine.
fn engine_labels(e: SpeechEngine) -> (&'static str, &'static str, u32) {
    match e {
        SpeechEngine::Vits => (VITS_MODEL_NAME, VITS_BACKEND, crate::ogec_vits::SAMPLE_RATE),
        SpeechEngine::Parler => (MODEL_NAME, BACKEND, tts::SAMPLE_RATE),
    }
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
    if !native_installed(state) {
        return None;
    }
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
    let req = SpeechRequest {
        input: input.to_string(),
        description: None,
        seed: None,
        temperature: None,
        max_seconds: None,
        nexus_inject: false,
        engine: None,
        // OGEC-6c: VITS honours speed 0.5..=2; Parler refuses anything but 1.0.
        speed: Some(speed),
    };
    let (engine, dir) = match choose_engine(&state.models_dir, &req) {
        Ok(Some(v)) => v,
        Ok(None) => return None,
        Err((s, r)) => return Some(openai_err(s, &r, "invalid-parameter")),
    };
    let (_checked_by, seed) = match precheck(state, &req).await {
        Ok(v) => v,
        Err((StatusCode::FORBIDDEN, r)) => {
            return Some(openai_err(StatusCode::FORBIDDEN, &r, "content-blocked"))
        }
        Err((s, r)) => return Some(openai_err(s, &r, "invalid-parameter")),
    };
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || match engine {
        SpeechEngine::Vits => run_vits(
            &st,
            &dir,
            &req,
            seed,
            crate::ogec_vits::VitsPlan::WHOLE,
            &mut |_| true,
            None,
            None,
        ),
        SpeechEngine::Parler => run_engine(
            &st,
            &dir,
            &req,
            seed,
            StreamPlan::whole_clip(),
            &mut |_| true,
            None,
            None,
        ),
    })
    .await;
    let (model_name, backend, rate) = engine_labels(engine);
    let (samples, sha) = match res {
        Ok(Ok((s, sha, _))) => (s, sha),
        Ok(Err(e)) => {
            if let Some((status, refusal)) = crate::licence_gate::media_answer(&e) {
                return Some(openai_err(status, &refusal, "licence-gate-refused"));
            }
            return Some(openai_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("speech synthesis failed:{e}"),
                "backend-error",
            ));
        }
        Err(_) => {
            return Some(openai_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "speech synthesis task failed",
                "internal-error",
            ))
        }
    };
    let wav = encode_wav_mono16(&samples, rate);
    let record =
        match finish_output(state, "speech", "wav", wav, model_name, &sha, backend, None).await {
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

/// One spoken sentence of a realtime voice response (UNX-RUN-11, 2026-12-08): the same checks as
/// `/v1/audio/speech` (length limits, the content gate on the text), then the native engine streams the audio
/// to `on_chunk` (VITS when installed, else Parler). Returns the whole clip, the model digest, the sample rate
/// and the model/backend labels for the provenance mark.
///
/// # Errors
/// `Err((status, reason))` with a fixed reason: no engine installed (503), the text breaks a limit (400) or the
/// content gate (403), or the engine failed. A cancelled run returns the audio made so far.
///
/// # Security
/// The text passes the gate before the engine runs (OGEC-SR-1); `cancel` stops the engine before its next step
/// (CWE-400); returning `false` from `on_chunk` stops it at the next chunk.
pub(crate) async fn realtime_speak(
    state: &Arc<RuntimeAppState>,
    text: &str,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    mut on_chunk: Box<dyn FnMut(&crate::audio_musicgen_candle::AudioChunk) -> bool + Send>,
) -> Result<(Vec<i16>, String, u32, &'static str, &'static str), (StatusCode, String)> {
    let req = SpeechRequest {
        input: text.to_string(),
        description: None,
        seed: None,
        temperature: None,
        max_seconds: None,
        nexus_inject: false,
        engine: None,
        speed: None,
    };
    let (engine, dir) = match choose_engine(&state.models_dir, &req)? {
        Some(v) => v,
        None => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "backend-unavailable:install vits-ljs with scripts/real/fetch_models.py".into(),
            ))
        }
    };
    let (_checked_by, seed) = precheck(state, &req).await?;
    let (model_name, backend, rate) = engine_labels(engine);
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || match engine {
        SpeechEngine::Vits => run_vits(
            &st,
            &dir,
            &req,
            seed,
            crate::ogec_vits::VitsPlan::STREAM,
            &mut *on_chunk,
            None,
            Some(cancel),
        ),
        SpeechEngine::Parler => run_engine(
            &st,
            &dir,
            &req,
            seed,
            STREAM_PLAN,
            &mut *on_chunk,
            None,
            Some(cancel),
        ),
    })
    .await;
    match res {
        Ok(Ok((samples, sha, _))) => Ok((samples, sha, rate, model_name, backend)),
        Ok(Err(e)) => Err(crate::licence_gate::media_answer(&e).unwrap_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "speech synthesis failed".into(),
        ))),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "speech synthesis task failed".into(),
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
    let (engine, dir) = match choose_engine(&state.models_dir, &req) {
        Ok(Some(v)) => v,
        Ok(None) => return None,
        Err(e) => return Some(Err(e)),
    };
    let (model_name, backend, rate) = engine_labels(engine);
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
    let mut start = crate::ogec_output::audio_start_line(rate, seed, model_name, &checked_by);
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
            let mut send = |c: &crate::audio_musicgen_candle::AudioChunk| {
                let line = crate::ogec_output::audio_chunk_line(seq, c, rate);
                seq += 1;
                // SECURITY: OGEC-SR-4 - a failed send means the client left: stop.
                txb.blocking_send(Ok(line)).is_ok()
            };
            match engine {
                SpeechEngine::Vits => run_vits(
                    &st2,
                    &dir,
                    &req,
                    seed,
                    crate::ogec_vits::VitsPlan::STREAM,
                    &mut send,
                    mb.as_ref(),
                    Some(cancel),
                ),
                SpeechEngine::Parler => run_engine(
                    &st2,
                    &dir,
                    &req,
                    seed,
                    STREAM_PLAN,
                    &mut send,
                    mb.as_ref(),
                    Some(cancel),
                ),
            }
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
        let wav = encode_wav_mono16(&samples, rate);
        match finish_output(&st, "speech", "wav", wav, model_name, &sha, backend, None).await {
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
        crate::ogec_vits::VitsPlan::STREAM.validate().unwrap();
    }

    fn req(engine: Option<&str>, description: Option<&str>, speed: Option<f64>) -> SpeechRequest {
        SpeechRequest {
            input: "Hello.".into(),
            description: description.map(str::to_string),
            seed: None,
            temperature: None,
            max_seconds: None,
            nexus_inject: false,
            engine: engine.map(str::to_string),
            speed,
        }
    }

    /// Fake model folders: `choose_engine` only checks that the files exist.
    fn models(tag: &str, vits: bool, parler: bool) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ogec-choose-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        if vits {
            let v = d.join("vits-ljs");
            std::fs::create_dir_all(&v).unwrap();
            for f in [
                "config.json",
                "vocab.json",
                "model.safetensors",
                "cmudict.dict",
            ] {
                std::fs::write(v.join(f), b"x").unwrap();
            }
        }
        if parler {
            let p = d.join("parler-tts-tiny");
            std::fs::create_dir_all(&p).unwrap();
            for f in ["config.json", "model.safetensors", "tokenizer.json"] {
                std::fs::write(p.join(f), b"x").unwrap();
            }
        }
        d
    }

    #[test]
    fn engine_choice_follows_the_rules() {
        let pick =
            |d: &std::path::Path, r: &SpeechRequest| choose_engine(d, r).map(|o| o.map(|(e, _)| e));
        let refusal = |d: &std::path::Path, r: &SpeechRequest| {
            choose_engine(d, r)
                .err()
                .unwrap_or((StatusCode::OK, String::new()))
        };
        let both = models("both", true, true);
        assert_eq!(
            pick(&both, &req(None, None, None)),
            Ok(Some(SpeechEngine::Vits))
        );
        assert_eq!(
            pick(&both, &req(None, Some("A calm voice."), None)),
            Ok(Some(SpeechEngine::Parler))
        );
        assert_eq!(
            pick(&both, &req(Some("parler"), None, None)),
            Ok(Some(SpeechEngine::Parler))
        );
        assert_eq!(
            pick(&both, &req(None, None, Some(1.5))),
            Ok(Some(SpeechEngine::Vits))
        );
        assert!(refusal(&both, &req(Some("parler"), None, Some(1.5)))
            .1
            .starts_with("speed-unsupported"));
        assert!(
            refusal(&both, &req(Some("vits"), Some("A calm voice."), None))
                .1
                .starts_with("description-unsupported")
        );
        assert!(refusal(&both, &req(Some("espeak"), None, None))
            .1
            .starts_with("engine-unknown"));
        for bad in [0.1, 2.5, f64::NAN] {
            assert!(refusal(&both, &req(None, None, Some(bad)))
                .1
                .starts_with("speed-out-of-range"));
        }
        let only_parler = models("parler", false, true);
        assert_eq!(
            pick(&only_parler, &req(None, None, None)),
            Ok(Some(SpeechEngine::Parler))
        );
        assert_eq!(
            refusal(&only_parler, &req(Some("vits"), None, None)).0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let only_vits = models("vits", true, false);
        assert_eq!(
            pick(&only_vits, &req(None, None, None)),
            Ok(Some(SpeechEngine::Vits))
        );
        assert_eq!(
            refusal(&only_vits, &req(None, Some("A calm voice."), None)).0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let none = models("none", false, false);
        assert_eq!(pick(&none, &req(None, None, None)), Ok(None));
        for d in [both, only_parler, only_vits, none] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
