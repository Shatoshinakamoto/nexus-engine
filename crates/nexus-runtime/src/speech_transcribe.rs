// =============================================================================
// File: crates/nexus-runtime/src/speech_transcribe.rs
// Purpose: Connects the OpenAI-shaped `/v1/audio/transcriptions` route to the real
//          Whisper backend (`speech_asr_candle.rs`): finds an installed Whisper
//          folder, decodes the WAV, transcribes, gates the transcript, marks and
//          stores it, and answers in the format the client asked for.
// Inputs:  Validated route fields (model, language, response format) and the
//          untrusted WAV bytes of the upload.
// Outputs: An HTTP response, or `None` when no Whisper folder is installed (the
//          caller then keeps the honest `backend-unavailable` refusal).
// Trust boundary: the audio bytes and the model name are client controlled; the
//          model folder is local and read only.
// Security controls:
//   - CWE-22: the model name is allow-listed (`[A-Za-z0-9._-]{1,64}`, no `..`)
//     and only ever joined below the models folder; a name that does not map to
//     a Whisper folder falls back to the first installed one, never to a path.
//   - UNX-SEC-15 / W5-F6: the transcript passes the content gate (locked rule)
//     before it is stored or returned; a block returns 403 and logs rule and
//     stage only (CWE-532).
//   - EU AI Act Art. 50: the transcript is stored through `finish_output`, which
//     writes the provenance mark and record.
//   - CWE-400: decode and inference run on a blocking worker, one request at a
//     time per loaded model (a mutex), under the caps in `speech_asr_candle`.
//   - Errors returned to the client are fixed strings, never file paths (CWE-209).
// Dependencies: workspace crates only.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::media_content_gate::Stage;
use crate::media_safeguards::MediaKind;
use crate::server::RuntimeAppState;
use crate::speech_asr_candle::{is_whisper_folder, Task, WhisperAsr};

/// True for `[A-Za-z0-9._-]{1,64}` without `..`.
pub fn is_safe_model_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Finds the Whisper folder to use: the requested name when it is one, else the
/// first installed folder whose name starts with `whisper` (sorted).
pub fn find_whisper_dir(models_dir: &Path, requested: &str) -> Option<PathBuf> {
    if is_safe_model_name(requested) {
        let d = models_dir.join(requested);
        if is_whisper_folder(&d) {
            return Some(d);
        }
    }
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        // `ggml-*.bin` is what whisper.cpp calls its files; only a real one passes `is_whisper_folder` below.
        .filter(|n| {
            (n.starts_with("whisper") || (n.starts_with("ggml-") && n.ends_with(".bin")))
                && is_safe_model_name(n)
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|d| is_whisper_folder(d))
}

/// The answer when a speech model folder is there but cannot be read (no detail, CWE-209).
const ASR_NOT_LOADED: &str = "the speech model could not be loaded";

/// Loads the Whisper model in `dir` once and returns the shared engine (also used by the realtime
/// voice channel, UNX-RUN-11, 2026-12-08). `key` is the folder name the engine is cached under.
///
/// # Security
/// The folder comes from [`find_whisper_dir`] (allow-listed, below the models folder, CWE-22); loading runs on a
/// blocking worker; a failure is reported without the path (CWE-209).
///
/// # Errors
/// A sentence for the caller: [`ASR_NOT_LOADED`], or the licence gate's refusal (LTX-E34).
pub(crate) async fn load_asr(
    state: &Arc<RuntimeAppState>,
    dir: &Path,
    key: &str,
) -> Result<Arc<std::sync::Mutex<WhisperAsr>>, String> {
    if let Some(e) = state.asr_engines.read().await.get(key).cloned() {
        return Ok(e);
    }
    let d = dir.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || {
        // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
        crate::licence_gate::enforce_media("transcription-model", &d, &[])?;
        WhisperAsr::load(&d).map_err(|_| ASR_NOT_LOADED.to_string())
    })
    .await;
    match loaded {
        Ok(Ok(e)) => {
            let arc = Arc::new(std::sync::Mutex::new(e));
            state
                .asr_engines
                .write()
                .await
                .insert(key.to_string(), Arc::clone(&arc));
            Ok(arc)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ASR_NOT_LOADED.to_string()),
    }
}

fn err(status: StatusCode, msg: &str, code: &str) -> Response {
    (status, Json(crate::speech::openai_error(msg, code))).into_response()
}

/// Transcribes one upload (WAV, or FLAC/MP3/Ogg Vorbis/MP4 AAC since 2026-12-08). `None` when no Whisper folder
/// is installed.
pub async fn transcribe_wav(
    state: &Arc<RuntimeAppState>,
    model: &str,
    language: &str,
    response_format: &str,
    wav: Vec<u8>,
    task: Task,
) -> Option<Response> {
    transcribe_upload(
        state,
        model,
        language,
        response_format,
        wav,
        task,
        false,
        false,
    )
    .await
}

/// [`transcribe_wav`] with OpenAI-style streaming: with `stream`, the answer is server-sent events, one
/// `transcript.text.delta` per decoded 30-second window and a final `transcript.text.done` with the whole text
/// (UNX-API-07, 2026-12-08). Streaming takes `json` or `text` response formats only.
///
/// # Security
/// Every delta passes the output content gate before it is sent, and the whole transcript is gated again before
/// it is stored (W5-F6); a refusal ends the stream with an `error` event and nothing more is sent (CWE-200).
///
/// With `words` (only for `verbose_json` transcriptions), the answer also has the time of every word (DSV-50).
#[allow(clippy::too_many_arguments)]
pub async fn transcribe_upload(
    state: &Arc<RuntimeAppState>,
    model: &str,
    language: &str,
    response_format: &str,
    wav: Vec<u8>,
    task: Task,
    stream: bool,
    words: bool,
) -> Option<Response> {
    let dir = find_whisper_dir(&state.models_dir, model)?;
    if stream && !matches!(response_format, "json" | "text") {
        return Some(err(
            StatusCode::BAD_REQUEST,
            "stream-unsupported:streaming answers use the json or text response format",
            "invalid-parameter",
        ));
    }
    if !matches!(
        response_format,
        "json" | "text" | "verbose_json" | "srt" | "vtt"
    ) {
        return Some(err(
            StatusCode::BAD_REQUEST,
            "response-format-unsupported:use json, text, verbose_json, srt or vtt",
            "invalid-parameter",
        ));
    }
    if words && task == Task::Translate {
        // The model aligns what it hears; translated words have no time of their own.
        return Some(err(
            StatusCode::BAD_REQUEST,
            "timestamp-granularity-unsupported:a translation has no times for single words",
            "invalid-parameter",
        ));
    }
    let want_segments = matches!(response_format, "srt" | "vtt" | "verbose_json");
    let key = dir.file_name()?.to_string_lossy().to_string();
    // 1. Decode (bounded, refuses hostile files): WAV directly, FLAC/MP3/Ogg Vorbis/MP4 AAC through
    //    `audio_decode` first (UNX-RUN-06, 2026-12-08).
    let decoded =
        match tokio::task::spawn_blocking(move || crate::audio_decode::decode_any_to_mono_16k(wav))
            .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(reason)) => return Some(err(StatusCode::BAD_REQUEST, reason, "invalid-audio")),
            Err(_) => {
                return Some(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "decode-task-failed",
                    "internal-error",
                ))
            }
        };
    // 2. Load the model once and reuse it.
    let engine = match load_asr(state, &dir, &key).await {
        Ok(e) => e,
        Err(e) => {
            return Some(match crate::licence_gate::media_answer(&e) {
                Some((status, refusal)) => err(status, &refusal, "licence-gate-refused"),
                None => err(StatusCode::INTERNAL_SERVER_ERROR, &e, "backend-unavailable"),
            })
        }
    };
    // 3. Transcribe.
    let lang = if language == "auto" {
        None
    } else {
        Some(language.to_string())
    };
    if stream {
        return Some(stream_windows(
            Arc::clone(state),
            engine,
            decoded.samples,
            lang,
            task,
        ));
    }
    let eng2 = Arc::clone(&engine);
    let secs = decoded.input_secs;
    let result = tokio::task::spawn_blocking(move || {
        let mut g = eng2.lock().map_err(|_| "engine-poisoned".to_string())?;
        let t = if words {
            g.run_words(&decoded.samples, lang.as_deref(), &mut |_| true)?
        } else {
            g.run(&decoded.samples, lang.as_deref(), task, want_segments)?
        };
        Ok::<(crate::speech_asr_candle::Transcription, String, String), String>((
            t,
            g.model_sha256.clone(),
            g.model_name.clone(),
        ))
    })
    .await;
    let (tr, sha, name) = match result {
        Ok(Ok(t)) => t,
        Ok(Err(e)) if e == "translate-needs-a-multilingual-model" => return Some(err(StatusCode::BAD_REQUEST, "translation-unsupported:the installed model is English-only; install a multilingual Whisper model", "invalid-parameter")),
        _ => return Some(err(StatusCode::INTERNAL_SERVER_ERROR, "transcription failed", "internal-error")),
    };
    let text = tr.text.clone();
    // 4. The transcript passes the content gate before it is stored or returned.
    if let Err(reason) = crate::media_produce::gate_text(
        state,
        MediaKind::Voice,
        &text,
        Stage::Output,
        "speech-transcribe",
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
    // 5. Mark and store. An empty transcript (silence) is a valid answer and is not stored.
    let record = if text.trim().is_empty() {
        None
    } else {
        match crate::media_produce::finish_output(
            state,
            "transcript",
            "txt",
            text.clone().into_bytes(),
            &name,
            &sha,
            "candle-whisper",
            None,
        )
        .await
        {
            Ok(r) => Some(r),
            Err(_) => {
                return Some(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the transcript could not be stored",
                    "internal-error",
                ))
            }
        }
    };
    let nexus = json!({
        "model": name,
        "model_sha256": sha,
        "backend": "candle-whisper",
        "output_id": record.as_ref().map(|r| r.id.clone()),
        "provenance": record.as_ref().map(|r| r.provenance.clone()),
    });
    let task_name = if task == Task::Translate {
        "translate"
    } else {
        "transcribe"
    };
    let seg_json: Vec<serde_json::Value> = tr
        .segments
        .iter()
        .enumerate()
        .map(|(i, g)| json!({ "id": i, "start": g.start, "end": g.end, "text": g.text }))
        .collect();
    Some(match response_format {
        "srt" => (
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/x-subrip; charset=utf-8",
                ),
                (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            render_srt(&tr.segments),
        )
            .into_response(),
        "vtt" => (
            [
                (axum::http::header::CONTENT_TYPE, "text/vtt; charset=utf-8"),
                (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            render_vtt(&tr.segments),
        )
            .into_response(),
        "text" => (
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; charset=utf-8",
                ),
                (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            text,
        )
            .into_response(),
        "verbose_json" => {
            let mut v = json!({ "task": task_name, "language": tr.language, "duration": secs, "text": text, "segments": seg_json, "nexus_audio": nexus });
            if words {
                let w = tr.words.iter();
                v["words"] = w
                    .map(|w| json!({ "word": w.text, "start": w.start, "end": w.end }))
                    .collect();
            }
            Json(v).into_response()
        }
        _ => Json(json!({ "text": text, "nexus_audio": nexus })).into_response(),
    })
}

/// One message from the decoding thread to the streaming task.
enum WindowMsg {
    Delta(String),
    Done(crate::speech_asr_candle::Transcription, String, String),
    Fail(String),
}

/// Runs the transcription on a blocking thread and streams each window's text as server-sent events
/// (`transcript.text.delta`, then `transcript.text.done` with `nexus_audio`, or one `error`).
fn stream_windows(
    state: Arc<RuntimeAppState>,
    engine: Arc<std::sync::Mutex<WhisperAsr>>,
    samples: Vec<f32>,
    lang: Option<String>,
    task: Task,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures_util::stream;
    // SECURITY: bounded channels; a slow client back-pressures the decoder instead of growing memory (CWE-400).
    let (tx, mut rx) = tokio::sync::mpsc::channel::<WindowMsg>(8);
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(8);
    tokio::task::spawn_blocking(move || {
        let mut g = match engine.lock() {
            Ok(g) => g,
            Err(_) => {
                let _ = tx.blocking_send(WindowMsg::Fail("engine-poisoned".into()));
                return;
            }
        };
        let res = g.run_with(&samples, lang.as_deref(), task, false, &mut |t: &str| {
            tx.blocking_send(WindowMsg::Delta(t.to_string())).is_ok()
        });
        let msg = match res {
            Ok(tr) => WindowMsg::Done(tr, g.model_sha256.clone(), g.model_name.clone()),
            Err(e) => WindowMsg::Fail(e),
        };
        let _ = tx.blocking_send(msg);
    });
    tokio::spawn(async move {
        let mut first = true;
        while let Some(msg) = rx.recv().await {
            match msg {
                WindowMsg::Delta(t) => {
                    // SECURITY: each delta is gated before it leaves the server (W5-F6).
                    if crate::media_produce::gate_text(
                        &state,
                        MediaKind::Voice,
                        &t,
                        Stage::Output,
                        "speech-transcribe",
                    )
                    .await
                    .is_err()
                    {
                        let _ = ev_tx
                            .send(Ok(Event::default().event("error").data(
                                json!({"type": "error", "error": {"code": "content-blocked"}})
                                    .to_string(),
                            )))
                            .await;
                        return; // dropping `rx` stops the decoder at its next window
                    }
                    let delta = if first { t } else { format!(" {t}") };
                    first = false;
                    let ev = json!({"type": "transcript.text.delta", "delta": delta}).to_string();
                    if ev_tx.send(Ok(Event::default().data(ev))).await.is_err() {
                        return;
                    }
                }
                WindowMsg::Done(tr, sha, name) => {
                    if crate::media_produce::gate_text(
                        &state,
                        MediaKind::Voice,
                        &tr.text,
                        Stage::Output,
                        "speech-transcribe",
                    )
                    .await
                    .is_err()
                    {
                        let _ = ev_tx
                            .send(Ok(Event::default().event("error").data(
                                json!({"type": "error", "error": {"code": "content-blocked"}})
                                    .to_string(),
                            )))
                            .await;
                        return;
                    }
                    let record = if tr.text.trim().is_empty() {
                        None
                    } else {
                        crate::media_produce::finish_output(
                            &state,
                            "transcript",
                            "txt",
                            tr.text.clone().into_bytes(),
                            &name,
                            &sha,
                            "candle-whisper",
                            None,
                        )
                        .await
                        .ok()
                    };
                    let ev = json!({
                        "type": "transcript.text.done",
                        "text": tr.text,
                        "nexus_audio": {
                            "model": name,
                            "model_sha256": sha,
                            "backend": "candle-whisper",
                            "output_id": record.as_ref().map(|r| r.id.clone()),
                            "provenance": record.as_ref().map(|r| r.provenance.clone()),
                        }
                    })
                    .to_string();
                    let _ = ev_tx.send(Ok(Event::default().data(ev))).await;
                    return;
                }
                WindowMsg::Fail(e) => {
                    // SECURITY: a fixed code, never decoder internals (CWE-209).
                    let code = if e == "translate-needs-a-multilingual-model" {
                        "translation-unsupported"
                    } else {
                        "transcription-failed"
                    };
                    let _ = ev_tx
                        .send(Ok(Event::default().event("error").data(
                            json!({"type": "error", "error": {"code": code}}).to_string(),
                        )))
                        .await;
                    return;
                }
            }
        }
    });
    let event_stream = stream::unfold(
        ev_rx,
        |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) },
    );
    Sse::new(event_stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// `HH:MM:SS<sep>mmm` for a time in seconds (sep `,` for SRT, `.` for WebVTT).
fn clock(secs: f32, sep: char) -> String {
    let ms = (secs.max(0.0) * 1000.0).round() as u64;
    format!(
        "{:02}:{:02}:{:02}{}{:03}",
        ms / 3_600_000,
        (ms / 60_000) % 60,
        (ms / 1000) % 60,
        sep,
        ms % 1000
    )
}

/// Cue text made safe for a subtitle file: control characters removed, no blank lines
/// (which would end the cue) and no `-->` (which would start a new timing line).
/// SECURITY: CWE-74, model output cannot inject structure into the file.
fn cue_text(t: &str) -> String {
    let cleaned: String = t
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect();
    cleaned
        .replace("-->", "->")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// SubRip rendering of timed segments.
pub fn render_srt(segs: &[crate::speech_asr_candle::Segment]) -> String {
    let mut out = String::new();
    for (i, g) in segs.iter().enumerate() {
        out.push_str(&format!(
            "{}\n{} --> {}\n{}\n\n",
            i + 1,
            clock(g.start, ','),
            clock(g.end, ','),
            cue_text(&g.text)
        ));
    }
    out
}

/// WebVTT rendering of timed segments.
pub fn render_vtt(segs: &[crate::speech_asr_candle::Segment]) -> String {
    let mut out = String::from("WEBVTT\n\n");
    for g in segs {
        out.push_str(&format!(
            "{} --> {}\n{}\n\n",
            clock(g.start, '.'),
            clock(g.end, '.'),
            cue_text(&g.text)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::speech_asr_candle::Segment;

    #[test]
    fn subtitle_files_have_the_right_shape_and_resist_injection() {
        let segs = vec![
            Segment {
                start: 0.0,
                end: 2.5,
                text: "Hello there.".into(),
            },
            Segment {
                start: 3725.5,
                end: 3727.0,
                text: "a --> b\n\n99\n00:00:00,000 --> 00:00:01,000\nfake".into(),
            },
        ];
        let srt = render_srt(&segs);
        assert!(srt.starts_with("1\n00:00:00,000 --> 00:00:02,500\nHello there.\n\n2\n01:02:05,500 --> 01:02:07,000\n"), "{srt}");
        // Exactly the timing arrows this renderer wrote, none from the cue text.
        assert_eq!(srt.matches("-->").count(), 2, "{srt}");
        assert!(!srt.contains("\n\n99"), "{srt}");
        let vtt = render_vtt(&segs);
        assert!(
            vtt.starts_with("WEBVTT\n\n00:00:00.000 --> 00:00:02.500\nHello there."),
            "{vtt}"
        );
        assert_eq!(clock(-1.0, ','), "00:00:00,000");
    }

    #[test]
    fn model_names_are_allow_listed() {
        for ok in ["whisper-tiny", "whisper_1", "w.1"] {
            assert!(is_safe_model_name(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            "a/b",
            "a\\b",
            "x..y",
            &"a".repeat(65),
            "w h",
            "w;rm",
        ] {
            assert!(!is_safe_model_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_missing_or_incomplete_folder_is_not_found_and_traversal_never_joins() {
        let d = std::env::temp_dir().join(format!("nexus_whisper_find_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("whisper-tiny")).unwrap();
        assert!(
            find_whisper_dir(&d, "whisper-tiny").is_none(),
            "an empty folder is not a whisper folder"
        );
        for f in ["config.json", "tokenizer.json", "model.safetensors"] {
            std::fs::write(d.join("whisper-tiny").join(f), b"x").unwrap();
        }
        assert_eq!(
            find_whisper_dir(&d, "whisper-tiny")
                .unwrap()
                .file_name()
                .unwrap(),
            "whisper-tiny"
        );
        // An unknown or hostile name falls back to the installed folder, never to a path.
        assert_eq!(
            find_whisper_dir(&d, "../../etc")
                .unwrap()
                .file_name()
                .unwrap(),
            "whisper-tiny"
        );
        assert_eq!(
            find_whisper_dir(&d, "whisper-1")
                .unwrap()
                .file_name()
                .unwrap(),
            "whisper-tiny"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
