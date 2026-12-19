// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/inject_routes.rs
// Purpose: HTTP side of the Rubik's Cube runtime's Safe Mutation Windows (RCR-4 part 3). A streamed chat request
//          that asks for it (`"nexus_inject": true`) is registered here under a random session id, which the server
//          sends to that client as the first stream chunk. While the stream runs, the client can add a user turn or
//          plain text with `POST /v1/nexus/sessions/{id}/inject`; it enters the generation at the next step boundary.
//          A user turn may carry one picture (`images`, MPI-3), encoded by the model's vision encoder before it is queued.
//          RCR-6: `POST /v1/nexus/sessions/{id}/undo` takes the last injection back; the stream then carries a
//          `nexus_rollback` notice telling the client how much of the text it received to keep.
//          MPX-1..3 (docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md): `when: "after_answer"` queues a follow-up that is
//          attached when the answer ends on its stop token (a `nexus_follow_up` notice marks where its answer
//          starts); `as: "context"` adds a framed context update with a fresh answer budget; `extend_tokens` raises
//          the budget on any injection.
// Inputs / trust boundaries: the session id (path) and the JSON body are untrusted client input. The id is a
//          128-bit value from the OS CSPRNG, known only to the client that opened the stream, and is the capability
//          to inject into that one stream.
// Outputs: `202 {"queued_tokens": n}`, or a JSON error; unknown and ended sessions answer the same 404.
// Security controls:
//   - Unguessable capability ids from the OS CSPRNG, never derived from input (CWE-330, CWE-639, NIST SC-13 n/a:
//     no cryptographic protection is claimed beyond unpredictability).
//   - Strict id format (32 lowercase hex) checked before any lookup (CWE-20).
//   - Bounded registry (MAX_INJECT_SESSIONS) and bounded content (MAX_INJECT_BYTES) (CWE-400).
//   - Injected text passes the same content gate as prompts and is encoded as text, never as control tokens
//     (CWE-74, OWASP LLM01); token ids are range-checked by `Injector::inject`.
//   - Entries are removed when the stream ends (RAII guard), so an id stops working with its stream (CWE-613).
//   - MPX: `as` / `when` allow-listed, `extend_tokens` capped (MAX_EXTEND_TOKENS) and bounded by the context window,
//     follow-ups attached only after a stop-token end and reported when they cannot be (CWE-20, CWE-400, CWE-754);
//     the context frame is fixed server text (CWE-74).
// Dependencies: axum (routing, already used by server.rs), getrandom (OS CSPRNG, already a dependency).
// =============================================================================

use crate::engine::NexusEngine;
use crate::engine::MAX_EXTEND_TOKENS;
use crate::error::RuntimeError;
use crate::server::{gate_chat_text, ApiError, RuntimeAppState};
use crate::serving::{InjectBudget, InjectKind, InjectWhen, Injector, UndoRequest};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Most streams that can be open for injection at the same time (`CWE-400`).
pub const MAX_INJECT_SESSIONS: usize = 256;
/// Largest injected content in bytes (`CWE-400`); the token cap of `MAX_INJECT_TOKENS` applies as well.
pub const MAX_INJECT_BYTES: usize = 32 * 1024;

/// One registered stream: its injector and the engine whose tokenizer encodes injected text.
struct Target {
    injector: Injector,
    engine: Arc<NexusEngine>,
}

/// Bounded map from session id to the stream it can inject into.
#[derive(Default)]
pub struct InjectRegistry {
    map: Mutex<HashMap<String, Target>>,
    /// MPX-12: authors and context feeds of the open streams (sub-capabilities, removed with their stream).
    authors: crate::authors::AuthorTable,
}

/// Removes its session from the registry when dropped (the stream ended, failed or was cancelled).
pub struct InjectGuard {
    state: Arc<RuntimeAppState>,
    id: String,
}

impl Drop for InjectGuard {
    fn drop(&mut self) {
        self.state.inject_sessions.remove(&self.id);
    }
}

impl InjectRegistry {
    /// Registers a new stream for `engine` and returns `(id, injector, guard)`.
    ///
    /// # Errors
    /// The registry is full, or the OS random source failed (fails closed: no predictable id is ever issued).
    pub fn register(
        state: &Arc<RuntimeAppState>,
        engine: Arc<NexusEngine>,
    ) -> Result<(String, Injector, InjectGuard), RuntimeError> {
        // SECURITY: 128 bits from the OS CSPRNG; an id is a bearer capability for one stream (CWE-330).
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw)
            .map_err(|_| RuntimeError::InvalidInput("random source unavailable".into()))?;
        let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let injector = engine.new_injector();
        let mut map = state
            .inject_sessions
            .map
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // SECURITY: bounded registry (CWE-400).
        if map.len() >= MAX_INJECT_SESSIONS {
            return Err(RuntimeError::InvalidInput(
                "too many injectable streams are open".into(),
            ));
        }
        map.insert(
            id.clone(),
            Target {
                injector: injector.clone(),
                engine,
            },
        );
        drop(map);
        let guard = InjectGuard {
            state: Arc::clone(state),
            id: id.clone(),
        };
        Ok((id, injector, guard))
    }

    fn remove(&self, id: &str) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
        // SECURITY: every author id of the stream ends with it (CWE-613).
        self.authors.remove_session(id);
    }

    /// Number of authors across open streams (diagnostics and tests).
    pub fn authors(&self) -> usize {
        self.authors.len()
    }

    fn get(&self, id: &str) -> Option<(Injector, Arc<NexusEngine>)> {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .map(|t| (t.injector.clone(), Arc::clone(&t.engine)))
    }

    /// Number of open injectable streams (diagnostics and tests).
    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// True when no injectable stream is open.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Body of `POST /v1/nexus/sessions/{id}/inject`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InjectRequest {
    /// The text to add.
    content: String,
    /// `"user_turn"` (default): close the assistant turn and add a user message with the model's own markers.
    /// `"text"`: add plain text inside the current assistant turn.
    /// `"context"` (MPX-3): a user turn framed as a context update for the answer being written, with a fresh
    /// answer budget, so the same prompt keeps going longer with the new context.
    /// `"tool_result"` (MPX-8): the result of a tool call the model made, added as the template's tool turn (Qwen's
    /// `<tool_response>`, Llama 3's tool header, ...); the model then answers with it. With `"when": "after_answer"`
    /// it waits for the tool-call turn to end and is answered in the same stream.
    #[serde(default)]
    r#as: Option<String>,
    /// MPX-1: `"now"` (default, next step boundary) or `"after_answer"` (queue until the answer ends on its stop
    /// token, then attach it and answer it in the same stream).
    #[serde(default)]
    when: Option<String>,
    /// MPX-2: extra tokens the answer may write from this point (0..=`MAX_EXTEND_TOKENS`).
    #[serde(default)]
    extend_tokens: Option<usize>,
    /// MPI-3 over HTTP: at most one base64 picture (PNG or JPEG, no data-URL prefix) for the added user turn.
    /// Needs a vision model and `"as": "user_turn"`.
    #[serde(default)]
    images: Vec<String>,
}

/// MPX-3: fixed server-side framing of a context update. The client's content is appended to it and encoded as
/// plain text (CWE-74); the frame asks the model to fold the update into the answer it is writing.
pub const CONTEXT_UPDATE_FRAME: &str = "Context update: ";
/// MPX-3: fixed text after the client's content, asking the model to continue rather than restart.
pub const CONTEXT_UPDATE_TAIL: &str =
    "\n\nContinue your previous answer from exactly where it stopped, with this in mind. Do not repeat anything you already wrote.";

/// MPX-3: the user-turn text of a context update: fixed frame, the client's content (encoded as text by the
/// caller, CWE-74), fixed tail.
pub fn context_update_text(content: &str) -> String {
    format!("{CONTEXT_UPDATE_FRAME}{content}{CONTEXT_UPDATE_TAIL}")
}

/// Most pictures one injection may carry (one user turn holds one picture: `image_turn_injection`).
pub const MAX_INJECT_IMAGES: usize = 1;

/// SECURITY: allow-list of the id format before any lookup (CWE-20).
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn not_found() -> Response {
    // Unknown, malformed and ended ids answer alike, so ids cannot be probed (CWE-204).
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": { "type": "session_not_found", "message": "no injectable stream with this id is running" }
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/sessions/{id}/inject`: queue content for a running streamed chat (RCR-4 part 3).
///
/// # Security
/// See the file header: capability id, bounded content, content gate, text-only encoding, vocabulary check.
pub(crate) async fn handle_session_inject(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Json(req): Json<InjectRequest>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) {
        return Ok(not_found());
    }
    if req.content.is_empty() || req.content.len() > MAX_INJECT_BYTES {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "content must be 1..={MAX_INJECT_BYTES} bytes"
        ))));
    }
    let mode = req.r#as.as_deref().unwrap_or("user_turn");
    // SECURITY: allow-listed modes (CWE-20).
    if !matches!(mode, "user_turn" | "text" | "context" | "tool_result") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "as must be \"user_turn\", \"context\", \"tool_result\" or \"text\"".into(),
        )));
    }
    let when = match req.when.as_deref().unwrap_or("now") {
        "now" => InjectWhen::Now,
        "boundary" => InjectWhen::Boundary,
        "after_answer" => InjectWhen::AfterAnswer,
        _ => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "when must be \"now\", \"boundary\" or \"after_answer\"".into(),
            )))
        }
    };
    // MPX-D2: a follow-up must close the assistant turn, so raw text cannot wait for the answer to end.
    if when == InjectWhen::AfterAnswer && mode == "text" {
        return Err(ApiError(RuntimeError::InvalidInput(
            "\"after_answer\" needs \"as\": \"user_turn\" or \"context\"".into(),
        )));
    }
    let extend_tokens = req.extend_tokens.unwrap_or(0);
    // SECURITY: bounded extension (CWE-400, MPX-SR-2); checked again by the injector and the session.
    if extend_tokens > MAX_EXTEND_TOKENS {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "extend_tokens must be 0..={MAX_EXTEND_TOKENS}"
        ))));
    }
    // MPX-D3: a context update gives the answer a fresh budget; follow-ups get one when they re-open the session.
    let budget = InjectBudget {
        extend_tokens,
        fresh: mode == "context",
    };
    // MPX-3: a context update carries the answer so far into the new answer, so the model continues it.
    let kind = match mode {
        "text" => InjectKind::Text,
        "context" => InjectKind::ContextTurn,
        _ => InjectKind::Turn,
    };
    let when_label = match when {
        InjectWhen::Now => "now",
        InjectWhen::Boundary => "boundary",
        InjectWhen::AfterAnswer => "after_answer",
    };
    // MPX-3: the context frame is fixed text; the client's content follows it and is encoded as text (CWE-74).
    let content = if mode == "context" {
        context_update_text(&req.content)
    } else {
        req.content.clone()
    };
    // SECURITY: bounded picture count before any decoding (CWE-400).
    if req.images.len() > MAX_INJECT_IMAGES {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "at most {MAX_INJECT_IMAGES} image per injection"
        ))));
    }
    if !req.images.is_empty() && matches!(mode, "text" | "tool_result") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "images need \"as\": \"user_turn\" or \"context\"".into(),
        )));
    }
    let Some((injector, engine)) = state.inject_sessions.get(&id) else {
        return Ok(not_found());
    };
    // SECURITY: injected text is a prompt and passes the same content gate (W5-F6).
    gate_chat_text(
        &state,
        &req.content,
        crate::media_content_gate::Stage::Prompt,
    )
    .await?;
    if let Some(b64) = req.images.first() {
        if !engine.supports_vision() {
            return Err(ApiError(RuntimeError::InvalidInput(
                "this model has no vision encoder; it cannot read images".into(),
            )));
        }
        // SECURITY: size-capped base64 and image decoding with pixel limits, same as chat pictures
        // (vision_input; CWE-400, CWE-409).
        let picture = crate::vision_input::decode_base64_picture(b64)?;
        // The vision encoder is CPU-heavy: run it off the async workers. The running stream keeps generating
        // meanwhile; the turn is queued whole when the picture is ready.
        let (ids, spans) =
            tokio::task::spawn_blocking(move || engine.image_turn_injection(&content, &picture))
                .await
                .map_err(|_| {
                    RuntimeError::InvalidInput("the picture could not be encoded".into())
                })??;
        let n = ids.len();
        injector.inject_kind(&ids, spans, kind, when, budget)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "queued_tokens": n, "images": 1, "when": when_label, "extend_tokens": extend_tokens })),
        )
            .into_response());
    }
    // SECURITY: content is encoded as plain text; turn markers come only from the vocabulary (CWE-74, LLM01).
    let ids = if mode == "tool_result" {
        // MPX-8: the template's own tool turn; the tool output is encoded as text (CWE-74).
        engine
            .tokenizer()
            .tool_result_injection(&content)
            .ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "this model's chat format has no tool turn; use \"as\": \"user_turn\"".into(),
                )
            })?
    } else if mode != "text" {
        engine
            .tokenizer()
            .chat_turn_injection(&content)
            .ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "this model's chat format has no user-turn injection; use \"as\": \"text\""
                        .into(),
                )
            })?
    } else {
        engine.tokenizer().encode(&content, false)
    };
    injector.inject_kind(&ids, Vec::new(), kind, when, budget)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "queued_tokens": ids.len(), "when": when_label, "extend_tokens": extend_tokens })),
    )
        .into_response())
}

/// `POST /v1/nexus/sessions/{id}/undo`: take back the last injection of a running streamed chat (RCR-6).
///
/// A queued injection is removed at once (`"undo": "dequeued"`). An applied one is undone at the next step
/// boundary (`"undo": "scheduled"`): the session returns to its checkpoint from just before the injection and the
/// stream sends a `nexus_rollback` notice (`tokens`, `keep_bytes`, `keep_chars`) before the regenerated text. An
/// undo with nothing to take back is counted in the final chunk's `nexus_undo_refused`.
///
/// # Security
/// Same capability id and same uniform 404 as `inject` (CWE-639, CWE-204); undo requests are bounded per stream
/// (CWE-400); undo never adds content, so there is nothing to gate.
pub(crate) async fn handle_session_undo(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) {
        return Ok(not_found());
    }
    let Some((injector, _)) = state.inject_sessions.get(&id) else {
        return Ok(not_found());
    };
    let what = match injector.request_undo()? {
        UndoRequest::Dequeued => "dequeued",
        UndoRequest::Scheduled => "scheduled",
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "undo": what })),
    )
        .into_response())
}

/// Body of `POST /v1/nexus/sessions/{id}/params` (MPX-9). Every field is optional; at least one must be set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ParamsRequest {
    /// New temperature (`0` = greedy).
    #[serde(default)]
    temperature: Option<f32>,
    /// New top-k (`0` turns it off).
    #[serde(default)]
    top_k: Option<usize>,
    /// New top-p in `(0, 1]`.
    #[serde(default)]
    top_p: Option<f32>,
    /// New repetition penalty (`repeat_penalty` is Ollama's name for it).
    #[serde(default, alias = "repeat_penalty")]
    repetition_penalty: Option<f32>,
    /// Replaces the request's stop strings (`[]` clears them; the model's own stops always stay).
    #[serde(default)]
    stop: Option<Vec<String>>,
    /// Replaces the logit bias: `{"<token id>": bias}` as in OpenAI's `logit_bias` (`{}` clears it).
    #[serde(default)]
    logit_bias: Option<std::collections::BTreeMap<String, f32>>,
    /// `"now"` (default, next step boundary) or `"boundary"` (next sentence or line end, MPX-6).
    #[serde(default)]
    when: Option<String>,
}

/// `POST /v1/nexus/sessions/{id}/params`: change the sampling settings of a running streamed chat from its next
/// token on (MPX-9 live parameter update). Answers `202 {"params": "queued", "when": ...}`. The change goes through
/// the same ordered mailbox as injections, is replayed at the same point after a preemption, and is undone by
/// `undo` like an injection.
///
/// # Security
/// Same capability id and uniform 404 as `inject` (CWE-639, CWE-204). Values pass the same validation as a new
/// request (CWE-20, NIST SI-10); logit-bias keys must be decimal token ids inside the vocabulary and the entry count
/// is capped (CWE-129, CWE-400). Stop strings are matched as text, never interpreted, and no content is added to
/// the context, so there is nothing for the content gate to read.
pub(crate) async fn handle_session_params(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Json(req): Json<ParamsRequest>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) {
        return Ok(not_found());
    }
    let when = match req.when.as_deref().unwrap_or("now") {
        "now" => InjectWhen::Now,
        "boundary" => InjectWhen::Boundary,
        _ => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "when must be \"now\" or \"boundary\"".into(),
            )))
        }
    };
    let logit_bias = match &req.logit_bias {
        None => None,
        Some(map) => {
            // SECURITY: bounded before parsing every key (CWE-400).
            if map.len() > crate::sampler::MAX_LOGIT_BIAS_ENTRIES {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "logit_bias may hold at most {} entries",
                    crate::sampler::MAX_LOGIT_BIAS_ENTRIES
                ))));
            }
            let mut v = Vec::with_capacity(map.len());
            for (k, &b) in map {
                // SECURITY: keys are allow-listed as short decimal ids (CWE-20); the range check follows.
                if k.is_empty() || k.len() > 10 || !k.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(ApiError(RuntimeError::InvalidInput(
                        "logit_bias keys must be token ids (decimal numbers)".into(),
                    )));
                }
                let id: u32 = k.parse().map_err(|_| {
                    RuntimeError::InvalidInput("logit_bias token id out of range".into())
                })?;
                v.push((id, b));
            }
            Some(v)
        }
    };
    let update = crate::sampler::LiveParams {
        temperature: req.temperature,
        top_k: req.top_k,
        top_p: req.top_p,
        repetition_penalty: req.repetition_penalty,
        stop_sequences: req.stop.clone(),
        logit_bias,
    };
    let Some((injector, _)) = state.inject_sessions.get(&id) else {
        return Ok(not_found());
    };
    injector.set_params(update, when)?;
    let when_label = if when == InjectWhen::Boundary {
        "boundary"
    } else {
        "now"
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "params": "queued", "when": when_label })),
    )
        .into_response())
}

/// MPX-11: largest total text of a rewound prompt (all message contents, or the raw prompt).
pub const MAX_REWIND_BYTES: usize = 512 * 1024;
/// MPX-11: most messages in a rewound chat.
pub const MAX_REWIND_MESSAGES: usize = 256;
/// MPX-11: how long a branch request waits for the stream's next step boundary.
const BRANCH_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// One chat message of a rewind body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RewindMessage {
    role: String,
    content: String,
}

/// Body of `POST /v1/nexus/sessions/{id}/rewind` (MPX-11): exactly one of `messages` (a chat, rendered with the
/// model's chat template) or `prompt` (raw text, as `/api/generate` takes it).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RewindRequest {
    #[serde(default)]
    messages: Option<Vec<RewindMessage>>,
    #[serde(default)]
    prompt: Option<String>,
}

/// `POST /v1/nexus/sessions/{id}/rewind`: "edit my prompt while it answers" (MPX-11, V9). At the next step boundary
/// the running answer starts over for the new prompt; the KV of the part it shares with the current context is
/// kept. The stream sends `nexus_rollback` with `tokens: 0` (drop everything received), then the new answer; its
/// final frame counts `nexus_rewinds`. Answers `202 {"rewind": "queued", "prompt_tokens": n}`.
///
/// # Security
/// Same capability id and uniform 404 as `inject` (CWE-639, CWE-204). Roles are allow-listed, message count and
/// total text are bounded (CWE-20, CWE-400), every text passes the prompt content gate (W5-F6, OWASP LLM01) and is
/// rendered by the model's own template (turn markers only from the vocabulary, CWE-74).
pub(crate) async fn handle_session_rewind(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Json(req): Json<RewindRequest>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) {
        return Ok(not_found());
    }
    let texts: Vec<&str> = match (&req.messages, &req.prompt) {
        (Some(m), None) => {
            if m.is_empty() || m.len() > MAX_REWIND_MESSAGES {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "messages must hold 1..={MAX_REWIND_MESSAGES} entries"
                ))));
            }
            // SECURITY: allow-listed roles (CWE-20).
            if m.iter()
                .any(|x| !matches!(x.role.as_str(), "system" | "user" | "assistant" | "tool"))
            {
                return Err(ApiError(RuntimeError::InvalidInput(
                    "role must be system, user, assistant or tool".into(),
                )));
            }
            m.iter().map(|x| x.content.as_str()).collect()
        }
        (None, Some(p)) => vec![p.as_str()],
        _ => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "send exactly one of \"messages\" or \"prompt\"".into(),
            )))
        }
    };
    let total: usize = texts.iter().map(|t| t.len()).sum();
    // SECURITY: bounded text before any tokenization (CWE-400).
    if total == 0 || total > MAX_REWIND_BYTES {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "the new prompt must hold 1..={MAX_REWIND_BYTES} bytes of text"
        ))));
    }
    let Some((injector, engine)) = state.inject_sessions.get(&id) else {
        return Ok(not_found());
    };
    // SECURITY: the edited prompt is a prompt and passes the same content gate (W5-F6).
    for t in &texts {
        gate_chat_text(&state, t, crate::media_content_gate::Stage::Prompt).await?;
    }
    let ids = match (req.messages, req.prompt) {
        (Some(m), _) => {
            let msgs: Vec<crate::tokenizer::ChatMessageInput> = m
                .into_iter()
                .map(|x| crate::tokenizer::ChatMessageInput {
                    role: x.role,
                    content: x.content,
                })
                .collect();
            engine.chat_prompt_token_ids(&msgs)?
        }
        (None, Some(p)) => engine.prompt_token_ids(&p)?,
        (None, None) => unreachable!("checked above"),
    };
    injector.rewind(&ids)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "rewind": "queued", "prompt_tokens": ids.len() })),
    )
        .into_response())
}

/// Body of `POST /v1/nexus/sessions/{id}/branch` (MPX-11): what the branch adds, as for `inject`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BranchRequest {
    /// The text the branch adds.
    content: String,
    /// `"user_turn"` (default), `"context"`, `"tool_result"` or `"text"`, as for `inject`.
    #[serde(default)]
    r#as: Option<String>,
}

/// `POST /v1/nexus/sessions/{id}/branch`: A/B branch of a running stream (MPX-11, V10). At the stream's next step
/// boundary its exact point is kept (KV shared copy-on-write); the running stream continues unchanged, and this
/// request generates the branch "with the content added" from that point and answers
/// `200 {"response", "done": true, "done_reason", "nexus_branch": {"from_tokens", "resumed_tokens"}}`.
///
/// # Security
/// Same capability id and uniform 404 as `inject` (CWE-639, CWE-204); bounded content and allow-listed `as`
/// (CWE-20, CWE-400); the content passes the prompt gate and the branch's answer the output gate (W5-F6); text is
/// encoded as text inside the model's own turn markers (CWE-74). The branch point's lingering id never leaves the
/// runtime. Waiting is bounded (30 s, at most `MAX_BRANCH_WAITERS` per stream).
pub(crate) async fn handle_session_branch(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Json(req): Json<BranchRequest>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) {
        return Ok(not_found());
    }
    if req.content.is_empty() || req.content.len() > MAX_INJECT_BYTES {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "content must be 1..={MAX_INJECT_BYTES} bytes"
        ))));
    }
    let mode = req.r#as.as_deref().unwrap_or("user_turn");
    // SECURITY: allow-listed modes (CWE-20).
    if !matches!(mode, "user_turn" | "text" | "context" | "tool_result") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "as must be \"user_turn\", \"context\", \"tool_result\" or \"text\"".into(),
        )));
    }
    let Some((injector, engine)) = state.inject_sessions.get(&id) else {
        return Ok(not_found());
    };
    gate_chat_text(
        &state,
        &req.content,
        crate::media_content_gate::Stage::Prompt,
    )
    .await?;
    let tok = engine.tokenizer();
    // SECURITY: content encoded as text; turn markers only from the vocabulary (CWE-74, LLM01).
    let added = match mode {
        "text" => tok.encode(&req.content, false),
        "tool_result" => tok.tool_result_injection(&req.content).ok_or_else(|| {
            RuntimeError::InvalidInput(
                "this model's chat format has no tool turn; use \"as\": \"user_turn\"".into(),
            )
        })?,
        "context" => tok
            .chat_turn_injection(&context_update_text(&req.content))
            .ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "this model's chat format has no user-turn injection; use \"as\": \"text\""
                        .into(),
                )
            })?,
        _ => tok.chat_turn_injection(&req.content).ok_or_else(|| {
            RuntimeError::InvalidInput(
                "this model's chat format has no user-turn injection; use \"as\": \"text\"".into(),
            )
        })?,
    };
    let rx = injector.request_branch()?;
    let engine2 = Arc::clone(&engine);
    let res = tokio::task::spawn_blocking(
        move || -> Result<(crate::engine::GenerationResult, usize, usize), RuntimeError> {
            let point =
                match rx.recv_timeout(BRANCH_WAIT) {
                    Ok(Some(p)) => p,
                    Ok(None) => return Err(RuntimeError::InvalidInput(
                        "this stream's model cannot branch (recurrent state, adapter or pictures)"
                            .into(),
                    )),
                    Err(_) => {
                        return Err(RuntimeError::InvalidInput(
                            "the stream ended before it could branch".into(),
                        ))
                    }
                };
            let from = point.tokens.len();
            let mut ids = point.tokens;
            ids.extend_from_slice(&added);
            let inj = engine2.new_injector();
            inj.set_resume(&point.id)?;
            let r = engine2.generate_ids_injectable(ids, &point.params, &inj, |_, _| true)?;
            Ok((r, from, inj.resumed_tokens()))
        },
    )
    .await
    .map_err(|_| RuntimeError::InvalidInput("the branch task failed".into()))??;
    let (r, from, resumed) = res;
    // SECURITY: the branch's answer passes the output gate like any reply (W5-F6).
    gate_chat_text(&state, &r.text, crate::media_content_gate::Stage::Output).await?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "response": r.text,
            "done": true,
            "done_reason": r.finish_reason,
            "nexus_branch": { "from_tokens": from, "resumed_tokens": resumed },
        })),
    )
        .into_response())
}

/// Body of `POST /v1/nexus/sessions/{id}/authors` (MPX-12).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorRequest {
    /// Shown in front of the author's text: 1..=32 of letters, digits, space, `-`, `_`, `.`.
    label: String,
    /// `true` for a context feed (file watcher, clipboard, retrieval): its chunks always go in as context updates.
    #[serde(default)]
    feed: bool,
}

/// Maps an author-table refusal to its HTTP answer.
fn author_refusal(e: crate::authors::AuthorError) -> Response {
    use crate::authors::AuthorError;
    let (status, kind, msg) = match e {
        AuthorError::NotFound => return not_found(),
        AuthorError::RateLimited { retry_after_secs } => {
            let mut r = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": { "type": "rate_limited",
                    "message": "this author sends too much; wait and try again", "retry_after_secs": retry_after_secs } })),
            )
                .into_response();
            if let Ok(v) = axum::http::HeaderValue::from_str(&retry_after_secs.to_string()) {
                r.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
            }
            return r;
        }
        AuthorError::BadLabel => (
            StatusCode::BAD_REQUEST,
            "invalid_label",
            "label must be 1..=32 of letters, digits, space, '-', '_' or '.'",
        ),
        AuthorError::TooMany => (
            StatusCode::BAD_REQUEST,
            "too_many_authors",
            "this stream already has the most authors allowed",
        ),
        AuthorError::NoRandom => (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "random source unavailable",
        ),
    };
    (
        status,
        Json(serde_json::json!({ "error": { "type": kind, "message": msg } })),
    )
        .into_response()
}

/// `POST /v1/nexus/sessions/{id}/authors`: the stream's owner adds an author or a context feed (MPX-12, V14/V15)
/// and gets its id: `201 {"author_id", "label", "feed", "inject_url"}`. Hand the id to that author only.
///
/// # Security
/// Only the session id (the owner's capability) can add authors (CWE-639, NIST AC-6); uniform 404; label
/// allow-list (CWE-20, CWE-74); bounded count (CWE-400); ids from the OS CSPRNG (CWE-330).
pub(crate) async fn handle_session_add_author(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
    Json(req): Json<AuthorRequest>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) || state.inject_sessions.get(&id).is_none() {
        return Ok(not_found());
    }
    let aid = match state
        .inject_sessions
        .authors
        .create(&id, &req.label, req.feed)
    {
        Ok(a) => a,
        Err(e) => return Ok(author_refusal(e)),
    };
    // A stream that ended between the check and the insert must not leave its author behind (CWE-613).
    if state.inject_sessions.get(&id).is_none() {
        state.inject_sessions.authors.remove_session(&id);
        return Ok(not_found());
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "author_id": aid,
            "label": req.label,
            "feed": req.feed,
            "inject_url": format!("/v1/nexus/authors/{aid}/inject"),
        })),
    )
        .into_response())
}

/// `GET /v1/nexus/sessions/{id}/authors`: labels and kinds of the stream's authors (MPX-12). Ids are not listed.
///
/// # Security
/// Owner's capability only; uniform 404 (CWE-639, CWE-204); author ids never leave this route (CWE-200).
pub(crate) async fn handle_session_list_authors(
    State(state): State<Arc<RuntimeAppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) || state.inject_sessions.get(&id).is_none() {
        return Ok(not_found());
    }
    let list: Vec<serde_json::Value> = state
        .inject_sessions
        .authors
        .list(&id)
        .into_iter()
        .map(|(label, feed)| serde_json::json!({ "label": label, "feed": feed }))
        .collect();
    Ok((StatusCode::OK, Json(serde_json::json!({ "authors": list }))).into_response())
}

/// `DELETE /v1/nexus/sessions/{id}/authors/{author}`: the owner revokes an author (MPX-12). `204` when revoked,
/// the uniform 404 otherwise. Its queued injections stay queued (the owner can take them back with undo).
///
/// # Security
/// Owner's capability only, and only for its own authors (CWE-639); revocation is immediate (NIST AC-2(8) spirit:
/// access removed when no longer needed).
pub(crate) async fn handle_session_revoke_author(
    State(state): State<Arc<RuntimeAppState>>,
    Path((id, author)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if !valid_id(&id) || !valid_id(&author) || state.inject_sessions.get(&id).is_none() {
        return Ok(not_found());
    }
    if state.inject_sessions.authors.revoke(&id, &author) {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Ok(not_found())
    }
}

/// Body of `POST /v1/nexus/authors/{author}/inject` (MPX-12): a subset of `inject` (no raw text, no pictures, no
/// budget changes).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorInjectRequest {
    /// The text to add; it goes in as `[label] content`.
    content: String,
    /// `"user_turn"` (default) or `"context"`; a feed always adds context.
    #[serde(default)]
    r#as: Option<String>,
    /// `"now"` (default), `"boundary"` or `"after_answer"`, as for `inject`.
    #[serde(default)]
    when: Option<String>,
}

/// `POST /v1/nexus/authors/{author}/inject`: an author adds a labelled turn, or a feed a labelled context chunk,
/// to the stream it was given (MPX-12). Answers like `inject` plus `"author": label`; `429` with `Retry-After`
/// when the author is over its rate limit.
///
/// # Security
/// The author id is a revocable sub-capability limited to this action (CWE-639, NIST AC-6); rate limited per author
/// on count and bytes (CWE-400); only labelled turns or context updates (no raw text that could continue the
/// assistant's words, no control tokens: CWE-74, OWASP LLM01); the text then takes the same path as `inject`
/// (size cap, content gate, text-only encoding).
pub(crate) async fn handle_author_inject(
    State(state): State<Arc<RuntimeAppState>>,
    Path(author): Path<String>,
    Json(req): Json<AuthorInjectRequest>,
) -> Result<Response, ApiError> {
    if !valid_id(&author) {
        return Ok(not_found());
    }
    if req.content.is_empty()
        || req.content.len() > MAX_INJECT_BYTES - crate::authors::MAX_AUTHOR_LABEL - 3
    {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "content must be 1..={} bytes",
            MAX_INJECT_BYTES - crate::authors::MAX_AUTHOR_LABEL - 3
        ))));
    }
    let a = match state
        .inject_sessions
        .authors
        .admit(&author, req.content.len())
    {
        Ok(a) => a,
        Err(e) => return Ok(author_refusal(e)),
    };
    let mode = if a.feed {
        "context"
    } else {
        req.r#as.as_deref().unwrap_or("user_turn")
    };
    // SECURITY: authors may add turns or context only (CWE-20, CWE-74).
    if !matches!(mode, "user_turn" | "context") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "as must be \"user_turn\" or \"context\"".into(),
        )));
    }
    let label = a.label.clone();
    let inner = InjectRequest {
        content: crate::authors::labelled(&a.label, &req.content),
        r#as: Some(mode.to_string()),
        when: req.when,
        extend_tokens: None,
        images: Vec::new(),
    };
    let resp = handle_session_inject(State(state), Path(a.session), Json(inner)).await?;
    if resp.status() != StatusCode::ACCEPTED {
        return Ok(resp);
    }
    // Add the author's label to the answer (the body is our own small JSON).
    let (parts, body) = resp.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .unwrap_or_default();
    let mut v: serde_json::Value =
        serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}));
    v["author"] = serde_json::json!(label);
    v["as"] = serde_json::json!(mode);
    Ok((parts.status, Json(v)).into_response())
}

/// Follows undos of one streamed response (RCR-6): remembers how much text each token added, so that when the
/// generation is rolled back to `n` tokens it can rewind the stream gate and tell the client what to keep.
pub(crate) struct RollbackTracker {
    /// Gate-text length in bytes after each token; `marks[0] == 0`.
    marks: Vec<usize>,
    /// Entries of `Injector::undone_at` already handled.
    seen: usize,
    /// MPX-1: entries of `Injector::follow_ups_applied_at` already announced.
    follow_ups_seen: usize,
    /// MPX-13: compactions already announced.
    compactions_seen: usize,
}

impl RollbackTracker {
    pub(crate) fn new() -> Self {
        Self {
            marks: vec![0],
            seen: 0,
            follow_ups_seen: 0,
            compactions_seen: 0,
        }
    }

    /// Handles rollbacks and follow-ups that happened since the last call; returns `(key, notice)` pairs: one
    /// `nexus_rollback` notice per rollback, then one `nexus_follow_up` notice per follow-up that entered (MPX-1:
    /// `tokens`, and `at_bytes` / `at_chars` of the text streamed so far where the follow-up's answer begins, so a
    /// client can split the reply into two turns). Call before passing the next piece to the gate, and once before
    /// the gate's `finish`.
    pub(crate) fn sync(
        &mut self,
        injector: &Injector,
        gate: &mut crate::media_stream_gate::StreamGate,
    ) -> Vec<(&'static str, serde_json::Value)> {
        let undone = injector.undone_at();
        let mut out = Vec::new();
        for &n in undone.iter().skip(self.seen) {
            // SECURITY: clamp to what this response saw, never index past it (CWE-129).
            let n = n.min(self.marks.len() - 1);
            let target = self.marks[n];
            self.marks.truncate(n + 1);
            let (keep_bytes, keep_chars) = gate.rewind(target);
            out.push((
                "nexus_rollback",
                serde_json::json!({ "tokens": n, "keep_bytes": keep_bytes, "keep_chars": keep_chars }),
            ));
        }
        self.seen = undone.len();
        let follow = injector.follow_ups_applied_at();
        // An undone follow-up shrinks the list; the counter follows it so the next one is announced again.
        self.follow_ups_seen = self.follow_ups_seen.min(follow.len());
        for &n in follow.iter().skip(self.follow_ups_seen) {
            // SECURITY: clamp to what this response saw (CWE-129).
            let n = n.min(self.marks.len() - 1);
            let at_bytes = self.marks[n];
            out.push((
                "nexus_follow_up",
                serde_json::json!({ "tokens": n, "at_bytes": at_bytes, "at_chars": gate.chars_upto(at_bytes) }),
            ));
        }
        self.follow_ups_seen = follow.len();
        // MPX-13: one `nexus_compacted` notice per compaction (labelled lossy: the model no longer sees the middle).
        let compactions = injector.compactions();
        for (at, r) in compactions.iter().skip(self.compactions_seen) {
            out.push((
                "nexus_compacted",
                serde_json::json!({ "tokens": at, "dropped": r.dropped, "kept": r.kept, "lossy": true }),
            ));
        }
        self.compactions_seen = compactions.len();
        out
    }

    /// Records the next token's piece.
    pub(crate) fn record(&mut self, piece: &str) {
        let last = self.marks.last().copied().unwrap_or(0);
        self.marks.push(last + piece.len());
    }
}

#[cfg(test)]
mod tests {
    use super::valid_id;

    #[test]
    fn id_format_is_allow_listed() {
        assert!(valid_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_id("0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_id("../../etc/passwd"));
        assert!(!valid_id(""));
        assert!(!valid_id("0123456789abcdef0123456789abcde"));
    }
}
