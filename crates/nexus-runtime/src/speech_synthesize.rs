// =============================================================================
// File: crates/nexus-runtime/src/speech_synthesize.rs
// Purpose: Connects the OpenAI-shaped `/v1/audio/speech` route to the real Piper
//          worker (`speech_tts_worker.rs`): gate the text, synthesise, mark and
//          store the audio, return the marked WAV.
// Inputs:  The validated request fields and the installed worker and voice.
// Outputs: A WAV response, a 4xx refusal, or `None` when no worker and voice are
//          installed or this computer cannot isolate the worker (the caller goes
//          on with the built-in voice, or answers `backend-unavailable`).
// Trust boundary: the text, voice name and format come from the client.
// Security controls:
//   - W5-F6 / UNX-SEC-15: the text passes the content gate (locked child-safety
//     rule, fail closed) BEFORE the worker starts; a block is a 403 whose log
//     entry names the rule and stage only (CWE-532). The audio says what the
//     text says, so the text check is the output check for speech.
//   - `UNX-SEC-18`: this route makes no voice clone (one fixed installed voice),
//     so it needs no consent record; cloning jobs keep the `evaluate_job` gate.
//   - EU AI Act Art. 50: the WAV is stored through `finish_output`, which writes
//     the mark into the file and the sidecar; the returned bytes are the marked
//     file, so the client's copy carries the mark.
//   - CWE-20: only WAV is written; the voice must be the installed voice or
//     `default`; anything else is a named 400.
// Dependencies: workspace crates only.
// =============================================================================

use std::sync::Arc;

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::media_content_gate::Stage;
use crate::media_safeguards::MediaKind;
use crate::server::RuntimeAppState;

fn err(status: StatusCode, msg: &str, code: &str) -> Response {
    (status, Json(crate::speech::openai_error(msg, code))).into_response()
}

/// Synthesises one request. `None` when no worker and voice are installed, and also when they are installed but this
/// computer cannot isolate the worker (everything except Linux on x86_64).
///
/// SECURITY: the worker is never started without its sandbox (CWE-636, NIST SC-39). Before 2026-12-26 such a
/// computer answered every request with a 500 (`isolation-unavailable`), even when a built-in voice was installed.
pub async fn synthesize_speech(
    state: &Arc<RuntimeAppState>,
    _model: &str,
    input: &str,
    voice: &str,
    speed: f64,
    response_format: &str,
) -> Option<Response> {
    let installed = crate::speech_tts_worker::discover(&state.models_dir)?;
    if !crate::speech_tts_worker::isolation_available() {
        return None;
    }
    if response_format != "wav" {
        return Some(err(
            StatusCode::BAD_REQUEST,
            "response-format-unsupported:this backend writes wav only; send response_format wav",
            "invalid-parameter",
        ));
    }
    if voice != "default" && voice != installed.name {
        return Some(err(
            StatusCode::BAD_REQUEST,
            &format!(
                "voice-unknown:the installed voice is {} (or use default)",
                installed.name
            ),
            "invalid-parameter",
        ));
    }
    // The text passes the gate before the worker starts.
    if let Err(reason) = crate::media_produce::gate_text(
        state,
        MediaKind::Voice,
        input,
        Stage::Prompt,
        "speech-synthesize",
    )
    .await
    {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(crate::speech::openai_error(&reason, "content-blocked")),
            )
                .into_response(),
        );
    }
    let dir = state.models_dir.clone();
    let (v2, text) = (installed.clone(), input.to_string());
    let wav = match tokio::task::spawn_blocking(move || {
        crate::speech_tts_worker::synthesize(&v2, &dir, &text, speed)
    })
    .await
    {
        Ok(Ok(w)) => w,
        Ok(Err(reason)) => {
            return Some(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("speech synthesis failed:{reason}"),
                "backend-error",
            ))
        }
        Err(_) => {
            return Some(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "speech synthesis task failed",
                "internal-error",
            ))
        }
    };
    let record = match crate::media_produce::finish_output(
        state,
        "speech",
        "wav",
        wav,
        &installed.name,
        "",
        "piper-isolated-worker",
        None,
    )
    .await
    {
        Ok(r) => r,
        Err(_) => {
            return Some(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the audio could not be stored",
                "internal-error",
            ))
        }
    };
    let dir = state.models_dir.clone();
    let id = record.id.clone();
    let stored =
        tokio::task::spawn_blocking(move || crate::media_output_registry::read_output(&dir, &id))
            .await;
    match stored {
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
        _ => Some(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the stored audio could not be read back",
            "internal-error",
        )),
    }
}
