// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/media_inject.rs
// Purpose: Mid-prompt injection for media generators (docs/roadmap/MID-PROMPT-INJECTION-PLAN.md, MPI-7..9): a
//          bounded mailbox per running media stream and the route that fills it,
//          `POST /v1/nexus/media/{id}/inject`. A streamed music or speech request that sends `"nexus_inject": true`
//          is registered here under a random id, which the server puts on that stream's start line. While the
//          stream runs, the client can send:
//            - `prompt`   (music): switch the text conditioning; it takes effect at the next decoder step;
//            - `append`   (speech): speak this text after the current sentence, in the same stream;
//            - `describe` (speech): use this voice description from the next sentence on.
//          Picture generation (SD-Turbo) has the engine side (`SdTurbo::generate_with_prompt_edits`) but no
//          streamed route yet, so it is not registered here.
// Inputs / trust boundaries: the id (path) and the JSON body are untrusted client input. The id is a 128-bit value
//          from the OS CSPRNG, known only to the client that opened the stream; it is the capability to edit that
//          one stream.
// Outputs: `202 {"queued": true, "kind": ...}` or a JSON error; unknown and ended ids answer the same 404. The
//          generator records where each edit entered (`applied()`), and the stream's done line lists it.
// Security controls:
//   - Capability ids from the OS CSPRNG, strict 32-hex format before any lookup, uniform 404 (CWE-330, CWE-639,
//     CWE-20, CWE-204); entries removed when the stream ends (RAII guard, CWE-613).
//   - Bounded registry (MAX_MEDIA_INJECT_SESSIONS), bounded text (MAX_EDIT_CHARS), bounded queue (MAX_QUEUED_EDITS)
//     and a cap on edits per stream (MAX_EDITS_PER_STREAM) (CWE-400, NIST SC-5).
//   - Every edit passes the same media content gate as the request's own text, with the locked child-safety rule,
//     before it is queued (OGEC-SR-1, UNX-SEC-15, fail closed); nothing ungated reaches a generator.
//   - Edit kinds are allow-listed per stream (a music stream takes only `prompt`, speech only `append` and
//     `describe`) (CWE-20). Edit text is never logged (CWE-532).
// Dependencies: axum (routing, already used by server.rs), getrandom (OS CSPRNG, already a dependency).
// =============================================================================

use crate::media_content_gate::Stage;
use crate::media_produce::gate_text;
use crate::media_safeguards::MediaKind;
use crate::server::RuntimeAppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Most media streams open for editing at the same time (CWE-400).
pub const MAX_MEDIA_INJECT_SESSIONS: usize = 64;
/// Longest edit text in characters (the music prompt limit; speech uses its own tighter limits too).
pub const MAX_EDIT_CHARS: usize = 1000;
/// Edits waiting in one stream's queue (CWE-400); a full queue answers 429.
pub const MAX_QUEUED_EDITS: usize = 4;
/// Edits one stream accepts in total (CWE-400): bounds the extra work a speech stream can be made to do.
pub const MAX_EDITS_PER_STREAM: usize = 8;

/// What an edit does. The wire names are `prompt`, `append` and `describe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditKind {
    /// Replace the conditioning prompt (music, pictures).
    Prompt,
    /// Speak more text after the current sentence (speech).
    Append,
    /// Change the voice description from the next sentence on (speech).
    Describe,
}

impl EditKind {
    /// Allow-listed parse of the wire name (CWE-20).
    fn parse(s: &str) -> Option<Self> {
        match s {
            "prompt" => Some(Self::Prompt),
            "append" => Some(Self::Append),
            "describe" => Some(Self::Describe),
            _ => None,
        }
    }

    /// Wire name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::Append => "append",
            Self::Describe => "describe",
        }
    }
}

/// One queued edit (already gated).
#[derive(Debug, Clone)]
pub struct MediaEdit {
    pub kind: EditKind,
    pub text: String,
}

#[derive(Default)]
struct Inner {
    queue: VecDeque<MediaEdit>,
    accepted: usize,
    applied: Vec<serde_json::Value>,
}

/// The mailbox shared by the route (producer) and the generator thread (consumer).
#[derive(Clone, Default)]
pub struct MediaMailbox {
    inner: Arc<Mutex<Inner>>,
}

impl MediaMailbox {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Queues an already gated edit.
    ///
    /// # Errors
    /// `queue-full` (MAX_QUEUED_EDITS waiting) or `edit-limit` (MAX_EDITS_PER_STREAM accepted) (CWE-400).
    pub fn push(&self, edit: MediaEdit) -> Result<(), &'static str> {
        let mut g = self.lock();
        if g.accepted >= MAX_EDITS_PER_STREAM {
            return Err("edit-limit");
        }
        if g.queue.len() >= MAX_QUEUED_EDITS {
            return Err("queue-full");
        }
        g.accepted += 1;
        g.queue.push_back(edit);
        Ok(())
    }

    /// Takes the oldest queued edit, if any.
    pub fn take(&self) -> Option<MediaEdit> {
        self.lock().queue.pop_front()
    }

    /// Takes the newest queued `prompt` edit and drops older `prompt` edits (only the latest conditioning matters
    /// at a step boundary). Other kinds stay queued.
    pub fn take_latest_prompt(&self) -> Option<String> {
        let mut g = self.lock();
        let mut latest = None;
        g.queue.retain(|e| {
            if e.kind == EditKind::Prompt {
                latest = Some(e.text.clone());
                false
            } else {
                true
            }
        });
        latest
    }

    /// Records where an edit entered: `unit` names the clock (`frame`, `step`, `sample`), `at` its position.
    pub fn record_applied(&self, kind: EditKind, unit: &str, at: usize) {
        self.lock()
            .applied
            .push(serde_json::json!({ "kind": kind.name(), unit: at }));
    }

    /// Where the edits entered, in order (for the stream's done line).
    pub fn applied(&self) -> serde_json::Value {
        serde_json::Value::Array(self.lock().applied.clone())
    }
}

struct Target {
    mailbox: MediaMailbox,
    media: MediaKind,
    accepts: &'static [EditKind],
}

/// Bounded map from id to the media stream it can edit.
#[derive(Default)]
pub struct MediaInjectRegistry {
    map: Mutex<HashMap<String, Target>>,
}

/// Removes its stream from the registry when dropped (the stream ended, failed or the client left).
pub struct MediaInjectGuard {
    state: Arc<RuntimeAppState>,
    id: String,
}

impl Drop for MediaInjectGuard {
    fn drop(&mut self) {
        self.state
            .media_inject
            .map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
    }
}

/// Edit kinds a music stream takes (music is gated as `MediaKind::Voice`, like its own prompt).
pub const MUSIC_EDITS: &[EditKind] = &[EditKind::Prompt];
/// Edit kinds a speech stream takes.
pub const SPEECH_EDITS: &[EditKind] = &[EditKind::Append, EditKind::Describe];

impl MediaInjectRegistry {
    /// Registers a stream of `media` that takes `accepts` and returns `(id, mailbox, guard)`.
    ///
    /// # Errors
    /// The registry is full, or the OS random source failed (fails closed: no predictable id is issued).
    pub fn register(
        state: &Arc<RuntimeAppState>,
        media: MediaKind,
        accepts: &'static [EditKind],
    ) -> Result<(String, MediaMailbox, MediaInjectGuard), String> {
        // SECURITY: 128 bits from the OS CSPRNG; the id is a bearer capability for one stream (CWE-330).
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw).map_err(|_| "random-source-unavailable".to_string())?;
        let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let mailbox = MediaMailbox::default();
        let mut map = state
            .media_inject
            .map
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // SECURITY: bounded registry (CWE-400).
        if map.len() >= MAX_MEDIA_INJECT_SESSIONS {
            return Err("too-many-editable-streams".into());
        }
        map.insert(
            id.clone(),
            Target {
                mailbox: mailbox.clone(),
                media,
                accepts,
            },
        );
        drop(map);
        Ok((
            id.clone(),
            mailbox,
            MediaInjectGuard {
                state: Arc::clone(state),
                id,
            },
        ))
    }

    fn get(&self, id: &str) -> Option<(MediaMailbox, MediaKind, &'static [EditKind])> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .map(|t| (t.mailbox.clone(), t.media, t.accepts))
    }

    /// Number of open editable streams (diagnostics and tests).
    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// True when no editable stream is open.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Adds the edit capability to a stream's start line (an NDJSON line ending in `\n`): `nexus_session`,
/// `nexus_inject_url` and `nexus_inject_kinds`. The id goes only to the client that opened the stream (CWE-639).
pub fn start_line_with_inject(line: &str, id: &str, accepts: &[EditKind]) -> String {
    let mut v: serde_json::Value =
        serde_json::from_str(line.trim_end()).unwrap_or_else(|_| serde_json::json!({}));
    v["nexus_session"] = serde_json::json!(id);
    v["nexus_inject_url"] = serde_json::json!(format!("/v1/nexus/media/{id}/inject"));
    v["nexus_inject_kinds"] =
        serde_json::json!(accepts.iter().map(|k| k.name()).collect::<Vec<_>>());
    let mut s = v.to_string();
    s.push('\n');
    s
}

/// Adds `nexus_edits_applied` to a done line (an NDJSON line ending in `\n`).
pub fn done_line_with_edits(line: &str, mailbox: &MediaMailbox) -> String {
    match serde_json::from_str::<serde_json::Value>(line.trim_end()) {
        Ok(mut v) => {
            v["nexus_edits_applied"] = mailbox.applied();
            let mut s = v.to_string();
            s.push('\n');
            s
        }
        Err(_) => line.to_string(),
    }
}

/// Body of `POST /v1/nexus/media/{id}/inject`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MediaInjectRequest {
    /// `prompt`, `append` or `describe`.
    kind: String,
    /// The new text.
    content: String,
}

/// SECURITY: allow-list of the id format before any lookup (CWE-20).
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn refuse(status: StatusCode, kind: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": { "type": kind, "message": message } })),
    )
        .into_response()
}

fn not_found() -> Response {
    // Unknown, malformed and ended ids answer alike, so ids cannot be probed (CWE-204).
    refuse(
        StatusCode::NOT_FOUND,
        "session_not_found",
        "no editable media stream with this id is running",
    )
}

/// `POST /v1/nexus/media/{id}/inject`: queue an edit for a running music or speech stream (MPI-8, MPI-9).
///
/// # Security
/// See the file header: capability id, allow-listed kinds, bounded text and queue, media content gate before
/// queueing.
pub(crate) async fn handle_media_inject(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Json(req): Json<MediaInjectRequest>,
) -> Response {
    if !valid_id(&id) {
        return not_found();
    }
    let Some(kind) = EditKind::parse(&req.kind) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_kind",
            "kind must be prompt, append or describe",
        );
    };
    let n = req.content.chars().count();
    if req.content.trim().is_empty() || n > MAX_EDIT_CHARS {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_content",
            &format!("content must be 1..={MAX_EDIT_CHARS} characters"),
        );
    }
    let Some((mailbox, media, accepts)) = state.media_inject.get(&id) else {
        return not_found();
    };
    if !accepts.contains(&kind) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "unsupported_kind",
            &format!(
                "this stream takes: {}",
                accepts
                    .iter()
                    .map(|k| k.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    if accepts.contains(&EditKind::Append) {
        // Speech keeps its own tighter limits (600 characters of text, 300 of description).
        let limit = if kind == EditKind::Describe {
            crate::ogec_tts::MAX_DESCRIPTION_CHARS
        } else {
            crate::ogec_tts::MAX_TEXT_CHARS
        };
        if n > limit {
            return refuse(
                StatusCode::BAD_REQUEST,
                "invalid_content",
                &format!("at most {limit} characters"),
            );
        }
    }
    // SECURITY: OGEC-SR-1 / UNX-SEC-15 - the edit passes the same media gate as the request's text, fail closed.
    if let Err(reason) = gate_text(&state, media, &req.content, Stage::Prompt, "media-inject").await
    {
        return refuse(StatusCode::FORBIDDEN, "content_blocked", &reason);
    }
    match mailbox.push(MediaEdit {
        kind,
        text: req.content,
    }) {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "queued": true, "kind": kind.name() })),
        )
            .into_response(),
        Err(r) => refuse(
            StatusCode::TOO_MANY_REQUESTS,
            r,
            "too many edits for this stream",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_kinds_are_allow_listed() {
        assert!(valid_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_id("../0123456789abcdef0123456789abc"));
        assert!(!valid_id("0123456789ABCDEF0123456789abcdef"));
        assert_eq!(EditKind::parse("append"), Some(EditKind::Append));
        assert_eq!(EditKind::parse("Append"), None);
        assert_eq!(EditKind::parse("system"), None);
    }

    #[test]
    fn mailbox_is_bounded_and_keeps_only_the_latest_prompt() {
        let m = MediaMailbox::default();
        let e = |k, t: &str| MediaEdit {
            kind: k,
            text: t.into(),
        };
        m.push(e(EditKind::Prompt, "a")).unwrap();
        m.push(e(EditKind::Append, "x")).unwrap();
        m.push(e(EditKind::Prompt, "b")).unwrap();
        m.push(e(EditKind::Prompt, "c")).unwrap();
        assert_eq!(m.push(e(EditKind::Prompt, "d")), Err("queue-full"));
        assert_eq!(m.take_latest_prompt().as_deref(), Some("c"));
        assert_eq!(m.take().map(|x| x.kind), Some(EditKind::Append));
        assert!(m.take().is_none());
        for _ in 0..4 {
            m.push(e(EditKind::Append, "y")).unwrap();
            m.take();
        }
        assert_eq!(
            m.push(e(EditKind::Append, "z")),
            Err("edit-limit"),
            "8 edits per stream at most"
        );
        m.record_applied(EditKind::Prompt, "frame", 50);
        assert_eq!(
            m.applied(),
            serde_json::json!([{ "kind": "prompt", "frame": 50 }])
        );
    }

    #[test]
    fn start_and_done_lines_carry_the_capability_and_the_record() {
        let l = start_line_with_inject("{\"type\":\"start\"}\n", "ab", MUSIC_EDITS);
        let v: serde_json::Value = serde_json::from_str(l.trim()).unwrap();
        assert_eq!(v["type"], "start");
        assert_eq!(v["nexus_inject_url"], "/v1/nexus/media/ab/inject");
        assert_eq!(v["nexus_inject_kinds"], serde_json::json!(["prompt"]));
        let m = MediaMailbox::default();
        m.record_applied(EditKind::Append, "sample", 1000);
        let d = done_line_with_edits("{\"type\":\"done\"}\n", &m);
        assert!(d.ends_with('\n'));
        assert!(d.contains("nexus_edits_applied"));
    }
}
