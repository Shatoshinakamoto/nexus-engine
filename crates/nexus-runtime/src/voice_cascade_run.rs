//! Voice cascade execution (`UNX-RUN-07`): speech in -> language model -> speech out.
//!
//! Purpose: `voice_cascade.rs` plans the three-stage cascade and names what is missing; this module
//! runs it with the backends this runtime already serves, by calling the same handlers the public
//! routes use, so every stage keeps its own validation, content gates and provenance marks:
//! 1. transcribe: `speech_transcribe::transcribe_wav` (native Whisper, WAV input);
//! 2. respond: `server::handle_v1_chat_completions` (the loaded text model, greedy by default);
//! 3. speak: the Piper worker when installed, else the native VITS engine (`ogec_speech`), WAV out.
//!
//! Route: `POST /v1/nexus/voice/cascade/run` with JSON
//! `{"audio_base64", "model", "asr_model"?, "language"?, "system"?, "voice"?, "max_tokens"?}`.
//! Answer: `{"ok", "transcript", "reply", "audio_base64", "audio_bytes", "stages": [{stage, ms, status}]}`;
//! a failing stage answers with its own status and `{"ok": false, "stage", "error"}`.
//!
//! Trust boundary: the request body is untrusted. Security controls:
//! - every field is allow-listed and bounded before any engine is touched (CWE-20, ASVS V5.1):
//!   audio at most 16 MiB decoded, strict base64, system text at most 2,000 characters, voice and
//!   model names from a small character set, at most 256 reply tokens (CWE-400);
//! - stage bodies are read with byte caps (CWE-400) and errors are passed on as the stage's own
//!   named refusal, never a stack trace (CWE-209);
//! - the content gates of the chat and speech stages run unchanged (UNX-D10, locked child-safety rule),
//!   because the stages are the existing handlers;
//! - no audio, transcript or reply is logged or stored by this module (CWE-532, CWE-200).
//!
//! Dependencies: `base64` (already pinned in the workspace), axum, serde.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::Deserialize;

use crate::server::RuntimeAppState;

/// Largest decoded WAV accepted (16 MiB, about 8 minutes of 16 kHz 16-bit mono).
pub const MAX_AUDIO_BYTES: usize = 16 * 1024 * 1024;
/// Largest reply the language model may write.
pub const MAX_REPLY_TOKENS: usize = 256;
/// Largest system text.
pub const MAX_SYSTEM_CHARS: usize = 2000;
/// Cap when reading a transcription or chat stage body.
const MAX_STAGE_JSON_BYTES: usize = 1024 * 1024;
/// Cap when reading the synthesized WAV.
const MAX_STAGE_AUDIO_BYTES: usize = 64 * 1024 * 1024;

/// The request body. Unknown fields are refused so a typo is not silently ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CascadeRunRequest {
    /// The spoken input: a WAV file, standard base64.
    pub audio_base64: String,
    /// The text model that writes the reply (as `/v1/chat/completions` names it).
    pub model: String,
    /// The Whisper folder name; default `whisper-tiny`.
    #[serde(default)]
    pub asr_model: Option<String>,
    /// Spoken language (ISO 639-1); default `en`.
    #[serde(default)]
    pub language: Option<String>,
    /// Optional system text for the reply.
    #[serde(default)]
    pub system: Option<String>,
    /// TTS voice; default `default` (the native voice; a Piper voice name when Piper is installed).
    #[serde(default)]
    pub voice: Option<String>,
    /// Reply length, 1..=256 tokens; default 128.
    #[serde(default)]
    pub max_tokens: Option<usize>,
}

/// A name from a small, safe character set (model, voice, language).
fn safe_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
        && !s.contains("..")
}

/// A JSON refusal for `stage` with `status`.
fn refuse(status: StatusCode, stage: &str, error: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "stage": stage, "error": error })),
    )
        .into_response()
}

/// Validated, normalised request values.
struct Checked {
    wav: Vec<u8>,
    model: String,
    asr_model: String,
    language: String,
    system: Option<String>,
    voice: String,
    max_tokens: usize,
}

// SECURITY: a hand-written Debug that prints sizes only, never the audio or the system text (CWE-532).
impl std::fmt::Debug for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checked")
            .field("wav_bytes", &self.wav.len())
            .field("model", &self.model)
            .field("asr_model", &self.asr_model)
            .field("language", &self.language)
            .field(
                "system_chars",
                &self.system.as_ref().map(|s| s.chars().count()),
            )
            .field("voice", &self.voice)
            .field("max_tokens", &self.max_tokens)
            .finish()
    }
}

/// Checks every field before any engine runs (CWE-20, CWE-400).
fn check(req: CascadeRunRequest) -> Result<Checked, String> {
    // SECURITY: bound the base64 text before decoding it (4 chars per 3 bytes, plus padding).
    if req.audio_base64.len() > MAX_AUDIO_BYTES / 3 * 4 + 8 {
        return Err(format!("audio-too-large:max {MAX_AUDIO_BYTES} bytes"));
    }
    let wav = base64::engine::general_purpose::STANDARD
        .decode(req.audio_base64.as_bytes())
        .map_err(|_| "audio-base64-invalid".to_string())?;
    if wav.is_empty() || wav.len() > MAX_AUDIO_BYTES {
        return Err("audio-size-out-of-range".into());
    }
    if !safe_name(&req.model, 256) {
        return Err("model-name-invalid".into());
    }
    let asr_model = req.asr_model.unwrap_or_else(|| "whisper-tiny".into());
    if !safe_name(&asr_model, 128) {
        return Err("asr-model-name-invalid".into());
    }
    let language = req.language.unwrap_or_else(|| "en".into());
    if !(2..=3).contains(&language.len()) || !language.chars().all(|c| c.is_ascii_lowercase()) {
        return Err("language-invalid:use an ISO 639-1 code".into());
    }
    if let Some(s) = &req.system {
        if s.chars().count() > MAX_SYSTEM_CHARS {
            return Err(format!("system-too-long:max {MAX_SYSTEM_CHARS} characters"));
        }
    }
    let voice = req.voice.unwrap_or_else(|| "default".into());
    if !safe_name(&voice, 64) {
        return Err("voice-name-invalid".into());
    }
    let max_tokens = req.max_tokens.unwrap_or(128);
    if !(1..=MAX_REPLY_TOKENS).contains(&max_tokens) {
        return Err(format!("max-tokens-out-of-range:1..={MAX_REPLY_TOKENS}"));
    }
    Ok(Checked {
        wav,
        model: req.model,
        asr_model,
        language,
        system: req.system,
        voice,
        max_tokens,
    })
}

/// Reads a stage response: its status and body bytes (capped).
async fn read_stage(
    resp: Response,
    cap: usize,
) -> (StatusCode, Option<axum::http::HeaderValue>, Vec<u8>) {
    let status = resp.status();
    let ctype = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .cloned();
    // SECURITY: capped read of an in-process body (CWE-400).
    let bytes = axum::body::to_bytes(resp.into_body(), cap)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    (status, ctype, bytes)
}

/// The stage's own error message, if its body is a JSON error.
fn stage_error(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let msg = v
        .pointer("/error/message")
        .or_else(|| v.pointer("/error"))
        .or_else(|| v.pointer("/refused"))
        .and_then(|m| m.as_str())
        .unwrap_or("stage-failed");
    msg.chars().take(300).collect()
}

/// `POST /v1/nexus/voice/cascade/run` (`UNX-RUN-07`): run all three stages for one spoken turn.
pub async fn handle_cascade_run(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CascadeRunRequest>,
) -> Response {
    let c = match check(req) {
        Ok(c) => c,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "request", &e),
    };
    let mut stages = Vec::new();

    // Stage 1: transcribe (native Whisper; WAV only).
    let t = Instant::now();
    let Some(resp) = crate::speech_transcribe::transcribe_wav(
        &state,
        &c.asr_model,
        &c.language,
        "json",
        c.wav,
        crate::speech_asr_candle::Task::Transcribe,
    )
    .await
    else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "transcribe",
            "no-asr-backend:install whisper-tiny",
        );
    };
    let (status, _, body) = read_stage(resp, MAX_STAGE_JSON_BYTES).await;
    if !status.is_success() {
        return refuse(status, "transcribe", &stage_error(&body));
    }
    let transcript = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("text")
                .and_then(|t| t.as_str())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    stages.push(serde_json::json!({"stage": "transcribe", "ms": t.elapsed().as_millis() as u64, "status": status.as_u16()}));
    if transcript.is_empty() {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "transcribe",
            "empty-transcript:no speech was recognised",
        );
    }

    // Stage 2: respond with the loaded text model, through the public chat handler (its gates included).
    let t = Instant::now();
    let mut messages = Vec::new();
    if let Some(s) = c.system.as_deref().filter(|s| !s.trim().is_empty()) {
        messages.push(serde_json::json!({"role": "system", "content": s}));
    }
    messages.push(serde_json::json!({"role": "user", "content": transcript}));
    let chat_req = serde_json::json!({
        "model": c.model, "messages": messages, "max_tokens": c.max_tokens, "temperature": 0.0, "stream": false,
    });
    let chat_req = match serde_json::from_value::<crate::server::OpenAiChatRequest>(chat_req) {
        Ok(r) => r,
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "respond", "chat-request-invalid"),
    };
    let resp =
        match crate::server::handle_v1_chat_completions(State(Arc::clone(&state)), Json(chat_req))
            .await
        {
            Ok(r) => r,
            Err(e) => e.into_response(),
        };
    let (status, _, body) = read_stage(resp, MAX_STAGE_JSON_BYTES).await;
    if !status.is_success() {
        return refuse(status, "respond", &stage_error(&body));
    }
    let reply = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.pointer("/choices/0/message/content")
                .and_then(|t| t.as_str())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    stages.push(serde_json::json!({"stage": "respond", "ms": t.elapsed().as_millis() as u64, "status": status.as_u16()}));
    if reply.is_empty() {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "respond", "empty-reply");
    }

    // Stage 3: speak (Piper worker when installed, else native VITS), validated like /v1/audio/speech.
    let t = Instant::now();
    let speech_body = serde_json::json!({"model": "tts-1", "input": reply, "voice": c.voice, "response_format": "wav"});
    let (model, input, voice, speed) = match crate::speech::validate_speech_request(&speech_body) {
        Ok(v) => v,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "speak", &e),
    };
    let resp = match crate::speech_synthesize::synthesize_speech(
        &state, &model, &input, &voice, speed, "wav",
    )
    .await
    {
        Some(r) => Some(r),
        None => crate::ogec_speech::synthesize_native(&state, &input, &voice, speed, "wav").await,
    };
    let Some(resp) = resp else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "speak",
            "no-speech-backend:install vits-ljs, or a Piper voice on Linux x86_64",
        );
    };
    let (status, ctype, audio) = read_stage(resp, MAX_STAGE_AUDIO_BYTES).await;
    let is_wav = ctype
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("audio/"));
    if !status.is_success() || !is_wav {
        return refuse(
            if status.is_success() {
                StatusCode::BAD_GATEWAY
            } else {
                status
            },
            "speak",
            &stage_error(&audio),
        );
    }
    stages.push(serde_json::json!({"stage": "speak", "ms": t.elapsed().as_millis() as u64, "status": status.as_u16()}));

    Json(serde_json::json!({
        "ok": true,
        "transcript": transcript,
        "reply": reply,
        "audio_bytes": audio.len(),
        "audio_base64": base64::engine::general_purpose::STANDARD.encode(&audio),
        "stages": stages,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(audio: &str) -> CascadeRunRequest {
        CascadeRunRequest {
            audio_base64: audio.into(),
            model: "m".into(),
            asr_model: None,
            language: None,
            system: None,
            voice: None,
            max_tokens: None,
        }
    }

    #[test]
    fn hostile_fields_are_refused_before_any_engine_runs() {
        assert_eq!(
            check(req("not base64!")).err().as_deref(),
            Some("audio-base64-invalid")
        );
        assert_eq!(
            check(req("")).err().as_deref(),
            Some("audio-size-out-of-range")
        );
        let big = "A".repeat(MAX_AUDIO_BYTES / 3 * 4 + 12);
        assert!(check(req(&big)).unwrap_err().starts_with("audio-too-large"));
        let mut r = req("UklGRg==");
        r.model = "../etc".into();
        assert_eq!(check(r).err().as_deref(), Some("model-name-invalid"));
        let mut r = req("UklGRg==");
        r.max_tokens = Some(MAX_REPLY_TOKENS + 1);
        assert!(check(r).unwrap_err().starts_with("max-tokens-out-of-range"));
        let mut r = req("UklGRg==");
        r.language = Some("EN".into());
        assert!(check(r).unwrap_err().starts_with("language-invalid"));
        let mut r = req("UklGRg==");
        r.system = Some("x".repeat(MAX_SYSTEM_CHARS + 1));
        assert!(check(r).unwrap_err().starts_with("system-too-long"));
        let mut r = req("UklGRg==");
        r.voice = Some("a b".into());
        assert_eq!(check(r).err().as_deref(), Some("voice-name-invalid"));
    }

    #[test]
    fn defaults_are_the_small_local_models() {
        let c = check(req("UklGRg==")).unwrap();
        assert_eq!(
            (
                c.asr_model.as_str(),
                c.language.as_str(),
                c.voice.as_str(),
                c.max_tokens
            ),
            ("whisper-tiny", "en", "default", 128)
        );
        assert_eq!(c.wav, b"RIFF");
    }
}
