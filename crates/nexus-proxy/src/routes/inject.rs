// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-proxy/src/routes/inject.rs
// Purpose: Mid-prompt injection through the middleware proxy (MPI-11 of docs/roadmap/MID-PROMPT-INJECTION-PLAN.md).
//          A streamed `/api/chat` request with `"nexus_inject": true` gets a proxy session id in its first NDJSON
//          line; while it streams, `POST /api/nexus/sessions/{id}/inject` (alias `/v1/nexus/sessions/{id}/inject`)
//          adds a user turn. Two modes, always labelled:
//            - `native`: the model is served by the NEXUS runtime, which injects at the next step boundary
//              (RCR-4). The proxy forwards the flag, keeps the runtime's session id to itself and relays injections.
//            - `restart`: any other upstream (Ollama) cannot take context mid-answer. The proxy ends the upstream
//              stream, appends the partial answer and the injected user turn to the conversation and opens a new
//              stream that continues into the same client response. It is a re-prompt, not a native injection,
//              and the stream says so (`nexus_inject_mode`, `nexus_injected` lines).
//          MPX-4 (docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md): the inject body also takes `when` ("now" |
//          "after_answer"), `as: "context"` and `extend_tokens`. Native streams forward them to the runtime. Restart
//          streams queue an `after_answer` turn until Ollama's answer ends with `done_reason: "stop"`, then open the
//          follow-up request into the same client response (labelled `follow_up`: nothing is aborted); a context
//          update is a framed user turn; `extend_tokens` raises `options.num_predict` of the next request.
// Inputs / trust boundaries: the session id (path) and JSON body come from the client (untrusted); the upstream
//          NDJSON is a local service's output, still parsed defensively and bounded.
// Outputs: NDJSON lines to the client; `202 {"mode", ...}` or a JSON error from the inject route.
// Security controls:
//   - 128-bit session ids from the OS CSPRNG (getrandom), allow-listed format, same 404 for unknown, malformed
//     and ended ids, entries removed when the stream ends (CWE-330, CWE-639, CWE-204, CWE-613).
//   - The runtime's own session id never leaves the proxy (it is a capability for the runtime stream).
//   - Bounded: sessions (MAX_PROXY_INJECT_SESSIONS), content bytes (MAX_INJECT_BYTES), queued injections
//     (channel of 4), restarts per stream (MAX_RESTARTS), accumulated answer (MAX_PARTIAL_BYTES), line size
//     (MAX_LINE_BYTES) (CWE-400, NIST SC-5).
//   - Injections go only to the upstream that served the stream, chosen by the startup-validated routing; the
//     client never names a URL (CWE-918, NIST SC-7); `gate_upstream` (offline switch) is honoured.
//   - Content is sent as message text in JSON, never spliced into markup (CWE-74); the runtime additionally
//     content-gates and encodes it as text.
// Dependencies: axum, reqwest, tokio, futures-util, serde_json (existing proxy dependencies), getrandom (OS CSPRNG,
//          already in the workspace).
// =============================================================================

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;

use crate::server::AppState;
use crate::upstream::Upstream;

/// Most injectable streams open at once (`CWE-400`).
pub const MAX_PROXY_INJECT_SESSIONS: usize = 256;
/// Largest injected content in bytes; same as the runtime's cap (`CWE-400`).
pub const MAX_INJECT_BYTES: usize = 32 * 1024;
/// Most re-prompts one `restart` stream may do (`CWE-400`: a client cannot loop an upstream). Follow-ups count too.
pub const MAX_RESTARTS: usize = 8;
/// Largest answer-budget extension per injection; same as the runtime's `MAX_EXTEND_TOKENS` (`CWE-400`).
pub const MAX_EXTEND_TOKENS: u64 = 8192;
/// Most follow-ups a restart stream holds while its answer runs (`CWE-400`).
const MAX_FOLLOW_UPS: usize = 8;
/// MPX-3 context-update framing, the same fixed text as the runtime's `inject_routes::context_update_text`
/// (kept in step by `tests`); the client's content goes between the two parts as message text (CWE-74).
pub const CONTEXT_UPDATE_FRAME: &str = "Context update: ";
/// See [`CONTEXT_UPDATE_FRAME`].
pub const CONTEXT_UPDATE_TAIL: &str =
    "\n\nContinue your previous answer from exactly where it stopped, with this in mind. Do not repeat anything you already wrote.";
/// Largest partial answer kept for a re-prompt (`CWE-400`).
const MAX_PARTIAL_BYTES: usize = 1024 * 1024;
/// Largest single upstream NDJSON line (`CWE-400`).
const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Longest a streamed reply may run in total (CWE-400). An injectable reply streams for as long as the model writes, so
/// the proxy's whole-request upstream timeout (`NEXUS_UPSTREAM_TIMEOUT_SECS`, default 30 s) is replaced for these two
/// streams by this cap plus [`STREAM_IDLE`]. Before this, every desktop reply longer than 30 s ended with "upstream
/// stream failed" (MPI-12 PC run 2026-12-01). Same cap as the P2P-AI profile's client.
pub const STREAM_MAX: std::time::Duration = std::time::Duration::from_secs(4 * 3600);
/// Longest wait for the response head or between two chunks of a streamed reply (CWE-400): a stalled upstream is
/// dropped after this, however long the whole reply may run. Generous for a slow CPU runtime whose output safety gate
/// releases text in windows.
pub const STREAM_IDLE: std::time::Duration = std::time::Duration::from_secs(300);

/// How a stream takes injections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectMode {
    /// The NEXUS runtime injects at the next step boundary.
    Native,
    /// The proxy ends the upstream stream and re-prompts with the injected turn.
    Restart,
}

impl InjectMode {
    fn label(self) -> &'static str {
        match self {
            InjectMode::Native => "native",
            InjectMode::Restart => "restart",
        }
    }
}

/// What the inject route needs to reach a stream.
struct Entry {
    mode: InjectMode,
    /// `restart`: the stream task's queue of injected user turns.
    queue: mpsc::Sender<Turn>,
    /// `native`: the runtime base URL and the runtime's session id, filled from the runtime's first line.
    native: Arc<Mutex<Option<(String, String)>>>,
}

static SESSIONS: LazyLock<Mutex<HashMap<String, Entry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn sessions() -> std::sync::MutexGuard<'static, HashMap<String, Entry>> {
    SESSIONS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Removes its session when the stream task ends, however it ends.
struct Guard(String);

impl Drop for Guard {
    fn drop(&mut self) {
        sessions().remove(&self.0);
        // SECURITY: author ids of the stream end with it (MPX-12, CWE-613).
        crate::routes::authors::remove_session(&self.0);
    }
}

/// True while the proxy stream `id` is open (MPX-12 author routes).
pub(crate) fn session_open(id: &str) -> bool {
    sessions().contains_key(id)
}

/// Builds an inject body for an author's labelled turn (MPX-12); no pictures and no budget change.
pub(crate) fn author_body(content: String, as_mode: &str, when: Option<String>) -> InjectBody {
    InjectBody {
        content,
        r#as: Some(as_mode.to_string()),
        when,
        extend_tokens: None,
        images: Vec::new(),
    }
}

/// SECURITY: allow-list of the id format before any lookup (CWE-20).
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 128 bits from the OS CSPRNG as 32 lowercase hex characters; `None` when the source fails (fail closed).
fn new_id() -> Option<String> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).ok()?;
    Some(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// One NDJSON line.
fn ndjson(v: &Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

fn refuse(status: StatusCode, kind: &str, msg: &str) -> Response {
    (
        status,
        Json(json!({ "error": { "type": kind, "message": msg } })),
    )
        .into_response()
}

/// Opens an injectable stream for an `/api/chat` request that asked for `nexus_inject` (MPI-11).
///
/// `forward` is the body the proxy would send upstream (packed messages, proxy-only fields removed); `upstream`
/// was chosen by `crate::upstream::for_model` and already passed `gate_upstream`.
///
/// # Errors
/// A JSON error response when the registry is full or the random source fails (both fail closed).
pub fn open_stream(
    state: &AppState,
    upstream: Upstream,
    mut forward: Map<String, Value>,
) -> Response {
    let mode = match upstream {
        Upstream::Runtime(_) => InjectMode::Native,
        Upstream::Ollama(_) => InjectMode::Restart,
    };
    let Some(id) = new_id() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "random_unavailable",
            "random source unavailable",
        );
    };
    let (qtx, qrx) = mpsc::channel::<Turn>(4);
    let native = Arc::new(Mutex::new(None));
    {
        let mut map = sessions();
        // SECURITY: bounded registry (CWE-400).
        if map.len() >= MAX_PROXY_INJECT_SESSIONS {
            return refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_streams",
                "too many injectable streams are open",
            );
        }
        map.insert(
            id.clone(),
            Entry {
                mode,
                queue: qtx,
                native: Arc::clone(&native),
            },
        );
    }
    let guard = Guard(id.clone());
    forward.insert("stream".into(), Value::Bool(true));
    if mode == InjectMode::Native {
        forward.insert("nexus_inject".into(), Value::Bool(true));
    } else {
        // Ollama does not know the flag; the proxy does the work.
        forward.remove("nexus_inject");
    }
    let model = forward.get("model").cloned().unwrap_or(Value::Null);
    let (tx, rx) = mpsc::channel::<Result<String, std::io::Error>>(64);
    let st = state.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let mut first = json!({
            "model": model,
            "message": { "role": "assistant", "content": "" },
            "done": false,
            "nexus_session": id,
            "nexus_inject_url": format!("/api/nexus/sessions/{id}/inject"),
            "nexus_inject_mode": mode.label(),
            // MPX-12: the owner adds authors / context feeds here (both modes: they inject through this proxy).
            "nexus_authors_url": format!("/api/nexus/sessions/{id}/authors"),
        });
        if mode == InjectMode::Native {
            // Undo (RCR-6 follow-up) needs the runtime's checkpoints, so only native streams offer it.
            first["nexus_undo_url"] = json!(format!("/api/nexus/sessions/{id}/undo"));
            // MPX-9: live parameter updates need the runtime's own sampler, so only native streams offer them.
            first["nexus_params_url"] = json!(format!("/api/nexus/sessions/{id}/params"));
            // MPX-11: rewind and branch need the runtime's session, so only native streams offer them.
            first["nexus_rewind_url"] = json!(format!("/api/nexus/sessions/{id}/rewind"));
            first["nexus_branch_url"] = json!(format!("/api/nexus/sessions/{id}/branch"));
        }
        if tx.send(Ok(ndjson(&first))).await.is_err() {
            return;
        }
        match mode {
            InjectMode::Native => run_native(&st, upstream, forward, native, &tx).await,
            InjectMode::Restart => run_restart(&st, upstream, forward, qrx, &tx, &model).await,
        }
    });
    let stream =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|l| (l, rx)) });
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
    );
    resp.headers_mut().insert(
        "x-nexus-inject-mode",
        HeaderValue::from_static(mode.label()),
    );
    resp
}

/// Sends an error line and returns (the stream then ends).
async fn fail(tx: &mpsc::Sender<Result<String, std::io::Error>>, model: &Value, msg: &str) {
    let _ = tx
        .send(Ok(ndjson(
            &json!({ "model": model, "done": true, "error": msg }),
        )))
        .await;
}

/// Longest time an injection waits for the runtime to open its side of a native stream (CWE-400).
pub const NATIVE_READY_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Waits until the runtime's session for proxy stream `id` is known, the stream ends, or [`NATIVE_READY_WAIT`] passes.
///
/// Returns the runtime base URL and session id, or `None` when the stream ended or the wait ran out.
/// Security: bounded polling (50 ms steps, 60 s at most) of in-process state only; no client input reaches a URL.
async fn wait_native_ready(
    id: &str,
    native: &Arc<Mutex<Option<(String, String)>>>,
) -> Option<(String, String)> {
    let deadline = tokio::time::Instant::now() + NATIVE_READY_WAIT;
    loop {
        if let Some(t) = native.lock().unwrap_or_else(|p| p.into_inner()).clone() {
            return Some(t);
        }
        if !sessions().contains_key(id) || tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Starts one streamed upstream `/api/chat` for an injectable reply.
///
/// The proxy client's whole-request timeout would cut a long reply mid-stream, so this request gets [`STREAM_MAX`]
/// instead; the response head must still arrive within [`STREAM_IDLE`], and [`Lines`] drops the stream after
/// `STREAM_IDLE` without a chunk.
///
/// Security: both waits stay bounded (CWE-400, NIST SC-5); the URL is the proxy's own upstream (no client input).
async fn send_stream(
    state: &AppState,
    url: &str,
    body: &Map<String, Value>,
) -> Result<reqwest::Response, &'static str> {
    let req = state
        .http_client
        .post(url)
        .timeout(STREAM_MAX)
        .json(body)
        .send();
    match tokio::time::timeout(STREAM_IDLE, req).await {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(_)) => Err("upstream unreachable"),
        Err(_) => Err("upstream did not answer"),
    }
}

/// Reads NDJSON lines from an upstream response, bounded per line (`CWE-400`).
struct Lines {
    body: futures_util::stream::BoxStream<'static, reqwest::Result<axum::body::Bytes>>,
    buf: Vec<u8>,
}

impl Lines {
    fn new(resp: reqwest::Response) -> Self {
        Self {
            body: resp.bytes_stream().boxed(),
            buf: Vec::new(),
        }
    }

    /// Next complete line, `Ok(None)` at the end, `Err` on a transport error or an oversized line.
    async fn next(&mut self) -> Result<Option<String>, String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line[..line.len() - 1])
                    .trim()
                    .to_string();
                if text.is_empty() {
                    continue;
                }
                return Ok(Some(text));
            }
            if self.buf.len() > MAX_LINE_BYTES {
                return Err("upstream line too long".into());
            }
            // SECURITY: a stalled upstream is dropped after STREAM_IDLE without a chunk (CWE-400).
            let next = match tokio::time::timeout(STREAM_IDLE, self.body.next()).await {
                Ok(n) => n,
                Err(_) => return Err("upstream stopped sending".into()),
            };
            match next {
                Some(Ok(chunk)) => self.buf.extend_from_slice(&chunk),
                Some(Err(_)) => return Err("upstream stream failed".into()),
                None => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    let text = String::from_utf8_lossy(&std::mem::take(&mut self.buf))
                        .trim()
                        .to_string();
                    return Ok(if text.is_empty() { None } else { Some(text) });
                }
            }
        }
    }
}

/// `native` mode: forward the runtime's stream, keeping its session id private.
async fn run_native(
    state: &AppState,
    upstream: Upstream,
    forward: Map<String, Value>,
    native: Arc<Mutex<Option<(String, String)>>>,
    tx: &mpsc::Sender<Result<String, std::io::Error>>,
) {
    let model = forward.get("model").cloned().unwrap_or(Value::Null);
    let url = format!("{}/api/chat", upstream.base());
    let resp = match send_stream(state, &url, &forward).await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            let code = r.status().as_u16();
            // NXDB-PC-26: say why the runtime refused a store pick instead of a bare status.
            let why = match forward.contains_key("nexus_nxdb") {
                true => crate::routes::chat::runtime_store_refusal(r).await,
                false => None,
            };
            let msg = why.unwrap_or_else(|| format!("upstream /api/chat returned HTTP {code}"));
            return fail(tx, &model, &msg).await;
        }
        Err(e) => return fail(tx, &model, e).await,
    };
    let mut lines = Lines::new(resp);
    loop {
        match lines.next().await {
            Ok(Some(text)) => {
                let Ok(mut v) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if let Some(rsid) = v.get("nexus_session").and_then(Value::as_str) {
                    // SECURITY: the runtime's capability id stays in the proxy (CWE-639); the line is not forwarded.
                    if valid_id(rsid) {
                        *native.lock().unwrap_or_else(|p| p.into_inner()) =
                            Some((upstream.base().to_string(), rsid.to_string()));
                    }
                    continue;
                }
                if let Some(o) = v.as_object_mut() {
                    o.remove("nexus_inject_url");
                    // SECURITY: the runtime's undo URL names its own capability id; the client uses the proxy's.
                    o.remove("nexus_undo_url");
                    o.remove("nexus_params_url");
                    o.remove("nexus_rewind_url");
                    o.remove("nexus_branch_url");
                    o.remove("nexus_authors_url");
                }
                if tx.send(Ok(ndjson(&v))).await.is_err() {
                    return; // client went away: dropping `lines` closes the upstream stream
                }
            }
            Ok(None) => return,
            Err(e) => return fail(tx, &model, &e).await,
        }
    }
}

/// `restart` mode: stream from Ollama; on an injection, end that stream, append the partial answer and the new user
/// turn, and continue with a new stream into the same client response.
async fn run_restart(
    state: &AppState,
    upstream: Upstream,
    mut forward: Map<String, Value>,
    mut queue: mpsc::Receiver<Turn>,
    tx: &mpsc::Sender<Result<String, std::io::Error>>,
    model: &Value,
) {
    let url = format!("{}/api/chat", upstream.base());
    let mut applied: Vec<usize> = Vec::new();
    let mut emitted_chunks = 0usize;
    let mut restarts = 0usize;
    // MPX-4: follow-ups waiting for the current answer to end, oldest first, and where they entered.
    let mut deferred: std::collections::VecDeque<Turn> = std::collections::VecDeque::new();
    let mut follow_ups: Vec<usize> = Vec::new();
    'outer: loop {
        if state.gate_upstream(&url).await.is_err() {
            return fail(tx, model, "upstream is blocked by the offline switch").await;
        }
        let resp = match send_stream(state, &url, &forward).await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                return fail(
                    tx,
                    model,
                    &format!("upstream /api/chat returned HTTP {}", r.status().as_u16()),
                )
                .await
            }
            Err(e) => return fail(tx, model, e).await,
        };
        let mut lines = Lines::new(resp);
        let mut partial = String::new();
        loop {
            tokio::select! {
                biased;
                inj = queue.recv(), if restarts < MAX_RESTARTS => {
                    let Some(turn) = inj else { continue };
                    if turn.after_answer {
                        // MPX-4: held until the answer ends; SECURITY: bounded (CWE-400), the extra one is dropped
                        // and reported in the final line like any follow-up that could not be attached.
                        if deferred.len() < MAX_FOLLOW_UPS {
                            deferred.push_back(turn);
                        }
                        continue;
                    }
                    // Drop the upstream response: the connection closes and Ollama stops generating.
                    drop(lines);
                    restarts += 1;
                    applied.push(emitted_chunks);
                    append_turn(&mut forward, &partial, turn);
                    let marker = json!({
                        "model": model,
                        "message": { "role": "assistant", "content": "" },
                        "done": false,
                        "nexus_injected": { "mode": "restart", "after_chunks": emitted_chunks },
                    });
                    if tx.send(Ok(ndjson(&marker))).await.is_err() {
                        return;
                    }
                    continue 'outer;
                }
                line = lines.next() => match line {
                    Ok(Some(text)) => {
                        let Ok(mut v) = serde_json::from_str::<Value>(&text) else { continue };
                        let done = v.get("done").and_then(Value::as_bool).unwrap_or(false);
                        if let Some(piece) = v.pointer("/message/content").and_then(Value::as_str) {
                            if partial.len() + piece.len() <= MAX_PARTIAL_BYTES {
                                partial.push_str(piece);
                            }
                            if !piece.is_empty() {
                                emitted_chunks += 1;
                            }
                        }
                        // MPX-4: an answer that ended on its own (`done_reason: "stop"`) with a follow-up waiting is
                        // not the end of the client's stream: its done line is replaced by a marker and the
                        // follow-up is sent as the next request (nothing is aborted, so it is labelled follow_up).
                        let stopped = v.get("done_reason").and_then(Value::as_str).is_none_or(|r| r == "stop");
                        if done && stopped && restarts < MAX_RESTARTS {
                            if let Some(turn) = deferred.pop_front() {
                                drop(lines);
                                restarts += 1;
                                applied.push(emitted_chunks);
                                follow_ups.push(emitted_chunks);
                                append_turn(&mut forward, &partial, turn);
                                let marker = json!({
                                    "model": model,
                                    "message": { "role": "assistant", "content": "" },
                                    "done": false,
                                    "nexus_follow_up": { "mode": "follow_up", "after_chunks": emitted_chunks },
                                });
                                if tx.send(Ok(ndjson(&marker))).await.is_err() {
                                    return;
                                }
                                continue 'outer;
                            }
                        }
                        if done {
                            v["nexus_inject_mode"] = json!("restart");
                            v["nexus_injections_applied"] = json!(applied);
                            v["nexus_follow_ups_applied"] = json!(follow_ups);
                            v["nexus_follow_ups_dropped"] = json!(deferred.len());
                        }
                        if tx.send(Ok(ndjson(&v))).await.is_err() {
                            return;
                        }
                        if done {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(e) => return fail(tx, model, &e).await,
                }
            }
        }
    }
}

/// Appends the partial answer (if any) and an injected turn to a restart stream's conversation, and applies the
/// turn's budget extension to `options.num_predict` (MPX-4). Context updates are framed with the fixed text.
fn append_turn(forward: &mut Map<String, Value>, partial: &str, turn: Turn) {
    let content = if turn.context {
        format!(
            "{CONTEXT_UPDATE_FRAME}{}{CONTEXT_UPDATE_TAIL}",
            turn.content
        )
    } else {
        turn.content
    };
    let msgs = forward
        .entry("messages")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(a) = msgs {
        if !partial.is_empty() {
            a.push(json!({ "role": "assistant", "content": partial }));
        }
        // MPI-3: a picture rides on the re-prompted user turn in Ollama's own `images` field.
        if turn.tool {
            // MPX-8: Ollama renders a `tool` message with the model's own tool-response template.
            a.push(json!({ "role": "tool", "content": content }));
        } else if turn.images.is_empty() {
            a.push(json!({ "role": "user", "content": content }));
        } else {
            a.push(json!({ "role": "user", "content": content, "images": turn.images }));
        }
    }
    if turn.extend_tokens > 0 {
        let opts = forward.entry("options").or_insert_with(|| json!({}));
        if let Some(o) = opts.as_object_mut() {
            // Ollama's default is 128 when unset; -1 / -2 mean unlimited / fill context and are kept as they are.
            let cur = o.get("num_predict").and_then(Value::as_i64).unwrap_or(128);
            if cur >= 0 {
                // SECURITY: bounded per injection and checked arithmetic (CWE-400, CWE-190).
                let ext = i64::try_from(turn.extend_tokens).unwrap_or(0);
                o.insert("num_predict".into(), json!(cur.saturating_add(ext)));
            }
        }
    }
}

/// Body of the proxy's inject route; same shape as the runtime's.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectBody {
    content: String,
    #[serde(default)]
    r#as: Option<String>,
    /// MPX-4: `"now"` (default) or `"after_answer"`.
    #[serde(default)]
    when: Option<String>,
    /// MPX-4: extra answer budget (0..=`MAX_EXTEND_TOKENS`).
    #[serde(default)]
    extend_tokens: Option<u64>,
    /// MPI-3: at most one base64 picture for the added user turn (vision models only; checked upstream).
    #[serde(default)]
    images: Vec<String>,
}

/// One injected user turn queued for a restart-mode stream.
pub(crate) struct Turn {
    content: String,
    images: Vec<String>,
    /// MPX-4: wait for the answer to end.
    after_answer: bool,
    /// MPX-4: a context update (framed text).
    context: bool,
    /// MPX-8: a tool result, re-prompted as an Ollama `tool` message.
    tool: bool,
    /// MPX-4: raise `num_predict` by this much on the next request.
    extend_tokens: u64,
}

/// Most pictures one injection may carry; same as the runtime (`CWE-400`).
pub const MAX_INJECT_IMAGES: usize = 1;
/// Largest request body of the inject routes, and of one base64 picture in it: the runtime's text-route cap, so a
/// picture the runtime would refuse is refused here first (`CWE-400`).
pub const INJECT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// `POST /api/nexus/sessions/{id}/inject` (alias `/v1/nexus/sessions/{id}/inject`): add content to a running
/// injectable stream (MPI-11).
///
/// # Security
/// See the file header: id allow-list and uniform 404, size cap, mode allow-list, fixed upstream.
pub async fn inject_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<InjectBody>,
) -> Response {
    let not_found = || {
        refuse(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "no injectable stream with this id is running",
        )
    };
    if !valid_id(&id) {
        return not_found();
    }
    if body.content.is_empty() || body.content.len() > MAX_INJECT_BYTES {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_content",
            "content must be 1..=32768 bytes",
        );
    }
    let as_mode = body.r#as.as_deref().unwrap_or("user_turn");
    // SECURITY: allow-listed modes (CWE-20).
    if !matches!(as_mode, "user_turn" | "text" | "context" | "tool_result") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_as",
            "as must be \"user_turn\", \"context\", \"tool_result\" or \"text\"",
        );
    }
    let when = body.when.as_deref().unwrap_or("now");
    if !matches!(when, "now" | "boundary" | "after_answer") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_when",
            "when must be \"now\", \"boundary\" or \"after_answer\"",
        );
    }
    if when == "after_answer" && as_mode == "text" {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_when",
            "\"after_answer\" needs \"as\": \"user_turn\" or \"context\"",
        );
    }
    let extend_tokens = body.extend_tokens.unwrap_or(0);
    // SECURITY: bounded extension (CWE-400).
    if extend_tokens > MAX_EXTEND_TOKENS {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_extend_tokens",
            "extend_tokens must be 0..=8192",
        );
    }
    // SECURITY: bounded picture count and size before anything is forwarded (CWE-400). The picture itself is
    // decoded and checked by the upstream that reads it.
    if body.images.len() > MAX_INJECT_IMAGES
        || body
            .images
            .iter()
            .any(|b| b.is_empty() || b.len() > INJECT_MAX_BODY_BYTES)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_images",
            "at most 1 base64 image per injection",
        );
    }
    if !body.images.is_empty() && matches!(as_mode, "text" | "tool_result") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_images",
            "images need \"as\": \"user_turn\" or \"context\"",
        );
    }
    let (mode, queue, native) = {
        let map = sessions();
        let Some(e) = map.get(&id) else {
            return not_found();
        };
        (e.mode, e.queue.clone(), Arc::clone(&e.native))
    };
    match mode {
        InjectMode::Restart => {
            // MPX-6: boundary-aligned injection needs the native runtime's token-step mailbox (not offered on restart).
            if when == "boundary" {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "unsupported_in_restart_mode",
                    "boundary-aligned injection needs the native NEXUS runtime; use \"when\": \"now\" or \"after_answer\"",
                );
            }
            // A re-prompt can only add a whole user turn; raw text inside the answer needs a native runtime.
            if as_mode == "text" {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "unsupported_in_restart_mode",
                    "this upstream cannot take raw text mid-answer; use \"as\": \"user_turn\"",
                );
            }
            let turn = Turn {
                content: body.content,
                images: body.images,
                after_answer: when == "after_answer",
                context: as_mode == "context",
                tool: as_mode == "tool_result",
                extend_tokens,
            };
            match queue.try_send(turn) {
                Ok(()) => {
                    // A follow-up is a second request after the first finished, not a restart (MPX-D7).
                    let label = if when == "after_answer" {
                        "follow_up"
                    } else {
                        "restart"
                    };
                    (
                        StatusCode::ACCEPTED,
                        Json(json!({ "mode": label, "queued": true, "when": when })),
                    )
                        .into_response()
                }
                Err(mpsc::error::TrySendError::Full(_)) => refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_injections",
                    "too many injections waiting",
                ),
                Err(mpsc::error::TrySendError::Closed(_)) => not_found(),
            }
        }
        InjectMode::Native => {
            // The client is told the stream is injectable on the proxy's own first line, before the runtime has
            // sent its session line (on a cold model that can take seconds). A message added in that gap waits here
            // for the runtime's side instead of failing (MPI-12 PC run 2026-12-01: the click landed in the gap and
            // the message was dropped with a toast). SECURITY: the wait is bounded (NATIVE_READY_WAIT, CWE-400) and
            // stops as soon as the stream ends.
            let target = match wait_native_ready(&id, &native).await {
                Some(t) => t,
                None => {
                    if !sessions().contains_key(&id) {
                        return not_found();
                    }
                    return refuse(
                        StatusCode::CONFLICT,
                        "not_ready",
                        "the stream has not started yet; retry shortly",
                    );
                }
            };
            let (base, rsid) = target;
            let url = format!("{base}/v1/nexus/sessions/{rsid}/inject");
            if state.gate_upstream(&url).await.is_err() {
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "offline",
                    "upstream is blocked by the offline switch",
                );
            }
            let resp = state
                .http_client
                .post(&url)
                .json(&{
                    // MPX-4: the new fields are passed through; the runtime validates them again.
                    let mut b = json!({ "content": body.content, "as": as_mode, "when": when, "extend_tokens": extend_tokens });
                    if !body.images.is_empty() {
                        b["images"] = json!(body.images);
                    }
                    b
                })
                .send()
                .await;
            match resp {
                Ok(r) => {
                    let status = StatusCode::from_u16(r.status().as_u16())
                        .unwrap_or(StatusCode::BAD_GATEWAY);
                    let mut v: Value = r.json().await.unwrap_or_else(|_| json!({}));
                    if status == StatusCode::NOT_FOUND {
                        return not_found();
                    }
                    if let Some(o) = v.as_object_mut() {
                        o.insert("mode".into(), json!("native"));
                    }
                    (status, Json(v)).into_response()
                }
                Err(_) => refuse(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    "the runtime did not answer",
                ),
            }
        }
    }
}

/// Open injectable streams (diagnostics and tests).
pub fn open_sessions() -> usize {
    sessions().len()
}

/// `POST /api/nexus/sessions/{id}/undo` (alias `/v1/nexus/sessions/{id}/undo`): take back the last message added to
/// a running native stream (RCR-6 follow-up, relayed by the proxy for the desktop's **Undo**).
///
/// Answers `202 {"undo": "dequeued" | "scheduled", "mode": "native"}` as the runtime does: `dequeued` when the
/// message had not entered the answer yet, `scheduled` when the runtime rolls back at its next step and then sends a
/// `nexus_rollback` line (relayed unchanged) telling the client how much of the text to keep.
///
/// Security: the same 128-bit capability id and allow-list as inject, the same `404` for unknown or ended ids
/// (CWE-639, CWE-204); no body is read; the request goes only to the runtime that serves the stream, through the
/// offline switch (CWE-918). Restart-mode streams (Ollama) have no checkpoints, so undo is refused there.
pub async fn undo_handler(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let not_found = || {
        refuse(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "no injectable stream with this id is running",
        )
    };
    if !valid_id(&id) {
        return not_found();
    }
    let (mode, native) = {
        let map = sessions();
        let Some(e) = map.get(&id) else {
            return not_found();
        };
        (e.mode, Arc::clone(&e.native))
    };
    if mode == InjectMode::Restart {
        return refuse(
            StatusCode::BAD_REQUEST,
            "unsupported_in_restart_mode",
            "this upstream re-prompts instead of continuing, so an added message cannot be taken back",
        );
    }
    let target = native.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some((base, rsid)) = target else {
        // Nothing can have entered a stream whose runtime side is not open yet.
        return refuse(
            StatusCode::CONFLICT,
            "not_ready",
            "the stream has not started yet; nothing to undo",
        );
    };
    let url = format!("{base}/v1/nexus/sessions/{rsid}/undo");
    if state.gate_upstream(&url).await.is_err() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "offline",
            "upstream is blocked by the offline switch",
        );
    }
    match state.http_client.post(&url).send().await {
        Ok(r) => {
            let status =
                StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            if status == StatusCode::NOT_FOUND {
                return not_found();
            }
            let mut v: Value = r.json().await.unwrap_or_else(|_| json!({}));
            if let Some(o) = v.as_object_mut() {
                // SECURITY: only the allow-listed outcome is passed on (CWE-20).
                if let Some(u) = o.get("undo").and_then(Value::as_str) {
                    if u != "dequeued" && u != "scheduled" {
                        o.remove("undo");
                    }
                }
                o.insert("mode".into(), json!("native"));
            }
            (status, Json(v)).into_response()
        }
        Err(_) => refuse(
            StatusCode::BAD_GATEWAY,
            "upstream_unreachable",
            "the runtime did not answer",
        ),
    }
}

/// Fields the proxy passes on to the runtime's params route (MPX-9); anything else is refused.
const PARAMS_FIELDS: &[&str] = &[
    "temperature",
    "top_k",
    "top_p",
    "repetition_penalty",
    "repeat_penalty",
    "stop",
    "logit_bias",
    "when",
];

/// Largest body of the params route (300 logit-bias entries and 16 stop strings fit easily).
pub const PARAMS_MAX_BODY_BYTES: usize = 32 * 1024;

/// `POST /api/nexus/sessions/{id}/params` (alias `/v1/nexus/sessions/{id}/params`): change the sampling settings of
/// a running native stream from its next token on (MPX-9). Answers `202 {"params": "queued", "when", "mode":
/// "native"}` as the runtime does; the runtime validates every value.
///
/// Security: the same 128-bit capability id, allow-list and uniform `404` as inject (CWE-639, CWE-204); the body is
/// size-capped by the router and must be an object with only allow-listed fields, which are rebuilt into a new
/// body (CWE-20); the request goes only to the runtime serving the stream, through the offline switch (CWE-918).
/// Restart-mode streams (Ollama) cannot change settings mid-answer, so the route is refused there.
pub async fn params_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let not_found = || {
        refuse(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "no injectable stream with this id is running",
        )
    };
    if !valid_id(&id) {
        return not_found();
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the body must be a JSON object",
        );
    };
    // SECURITY: allow-listed fields only, copied into a fresh body (CWE-20).
    if let Some(k) = obj.keys().find(|k| !PARAMS_FIELDS.contains(&k.as_str())) {
        let msg = format!("unknown field {:?}", k.chars().take(40).collect::<String>());
        return refuse(StatusCode::BAD_REQUEST, "invalid_request", &msg);
    }
    if obj.keys().all(|k| k == "when") {
        return refuse(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the parameter update changes nothing",
        );
    }
    let forward: Map<String, Value> = obj.into_iter().collect();
    relay_native(
        &state,
        &id,
        "params",
        forward,
        &["params", "when", "error"],
        "its settings cannot change mid-answer",
    )
    .await
}

/// Sends `forward` to the runtime route `/v1/nexus/sessions/{rsid}/{route}` of the native stream `id` and passes
/// back only `answer_fields` of its JSON answer, plus `"mode": "native"` (MPX-9, MPX-11).
///
/// Security: uniform `404` for unknown or ended ids (CWE-639, CWE-204); restart-mode streams are refused with
/// `why`; the request goes only to the runtime serving the stream, through the offline switch (CWE-918); only
/// allow-listed answer fields pass (CWE-20, CWE-209).
async fn relay_native(
    state: &AppState,
    id: &str,
    route: &str,
    forward: Map<String, Value>,
    answer_fields: &[&str],
    why: &str,
) -> Response {
    let not_found = || {
        refuse(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "no injectable stream with this id is running",
        )
    };
    let (mode, native) = {
        let map = sessions();
        let Some(e) = map.get(id) else {
            return not_found();
        };
        (e.mode, Arc::clone(&e.native))
    };
    if mode == InjectMode::Restart {
        let msg = format!("this upstream re-prompts instead of continuing, so {why}");
        return refuse(StatusCode::BAD_REQUEST, "unsupported_in_restart_mode", &msg);
    }
    let target = native.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some((base, rsid)) = target else {
        return refuse(
            StatusCode::CONFLICT,
            "not_ready",
            "the stream has not started yet; try again in a moment",
        );
    };
    let url = format!("{base}/v1/nexus/sessions/{rsid}/{route}");
    if state.gate_upstream(&url).await.is_err() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "offline",
            "upstream is blocked by the offline switch",
        );
    }
    match state
        .http_client
        .post(&url)
        .json(&Value::Object(forward))
        .send()
        .await
    {
        Ok(r) => {
            let status =
                StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            if status == StatusCode::NOT_FOUND {
                return not_found();
            }
            let v: Value = r.json().await.unwrap_or_else(|_| json!({}));
            // SECURITY: only allow-listed fields of the runtime's answer are passed on (CWE-20, CWE-209).
            let mut out = Map::new();
            for k in answer_fields {
                if let Some(x) = v.get(*k) {
                    out.insert((*k).into(), x.clone());
                }
            }
            out.insert("mode".into(), json!("native"));
            (status, Json(Value::Object(out))).into_response()
        }
        Err(_) => refuse(
            StatusCode::BAD_GATEWAY,
            "upstream_unreachable",
            "the runtime did not answer",
        ),
    }
}

/// Largest body of the rewind route (the runtime's `MAX_REWIND_BYTES` of text plus JSON framing).
pub const REWIND_MAX_BODY_BYTES: usize = 512 * 1024 + 64 * 1024;

/// Parses a relay body: a JSON object holding only `allowed` fields (SECURITY: CWE-20), rebuilt into a new map.
fn allow_listed(body: &[u8], allowed: &[&str]) -> Result<Map<String, Value>, Response> {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) else {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the body must be a JSON object",
        ));
    };
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        let msg = format!("unknown field {:?}", k.chars().take(40).collect::<String>());
        return Err(refuse(StatusCode::BAD_REQUEST, "invalid_request", &msg));
    }
    Ok(obj.into_iter().collect())
}

/// `POST /api/nexus/sessions/{id}/rewind` (alias `/v1/...`): restart a running native stream's answer for an
/// edited prompt (MPX-11, `messages` or `prompt`). Relayed to the runtime, which validates and gates the text.
///
/// Security: as [`params_handler`]; the body is capped by the router and allow-listed here.
pub async fn rewind_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if !valid_id(&id) {
        return refuse(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "no injectable stream with this id is running",
        );
    }
    let forward = match allow_listed(&body, &["messages", "prompt"]) {
        Ok(f) => f,
        Err(r) => return r,
    };
    relay_native(
        &state,
        &id,
        "rewind",
        forward,
        &["rewind", "prompt_tokens", "error"],
        "it cannot be rewound",
    )
    .await
}

/// `POST /api/nexus/sessions/{id}/branch` (alias `/v1/...`): A/B branch of a running native stream from its
/// current point (MPX-11, `content` and `as`); answers with the branch's whole reply.
///
/// Security: as [`params_handler`]; the body is capped by the router and allow-listed here.
pub async fn branch_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if !valid_id(&id) {
        return refuse(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "no injectable stream with this id is running",
        );
    }
    let forward = match allow_listed(&body, &["content", "as"]) {
        Ok(f) => f,
        Err(r) => return r,
    };
    relay_native(
        &state,
        &id,
        "branch",
        forward,
        &["response", "done", "done_reason", "nexus_branch", "error"],
        "it cannot branch",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MPX-8: a restart-mode tool result is re-prompted as an Ollama `tool` message after the partial answer.
    #[test]
    fn restart_tool_result_becomes_a_tool_message() {
        let mut fwd = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "weather?"}]})
            .as_object()
            .unwrap()
            .clone();
        let turn = Turn {
            content: "{\"temp_c\": 21}".into(),
            images: Vec::new(),
            after_answer: true,
            context: false,
            tool: true,
            extend_tokens: 0,
        };
        append_turn(&mut fwd, "<tool_call>...</tool_call>", turn);
        let m = fwd["messages"].as_array().unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(m[1]["role"], "assistant");
        assert_eq!(
            m[2],
            serde_json::json!({"role": "tool", "content": "{\"temp_c\": 21}"})
        );
    }

    #[test]
    fn ids_are_allow_listed_and_random() {
        let a = new_id().unwrap();
        let b = new_id().unwrap();
        assert!(valid_id(&a) && valid_id(&b) && a != b);
        assert!(!valid_id("../../x"));
        assert!(!valid_id(&a.to_uppercase()));
    }
}
