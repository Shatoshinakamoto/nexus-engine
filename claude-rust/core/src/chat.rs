//! File: claude-rust/core/src/chat.rs
//!
//! Purpose: streaming chat for the bridge's `chat.start` / `chat.cancel` (plan section 4.3). The app posts the
//! conversation to the local proxy's `/api/chat` with `stream: true`, decodes the NDJSON reply and forwards
//! `meta`, `delta`, `done` and `error` events with a stream id, so the window never holds a socket and
//! cancelling is one call. Port of claude-electron `src/main/chat.ts` (same validation, limits and messages).
//! Inputs: a ChatRequest from the window (untrusted); the proxy's streamed reply (local service, still bounded).
//! Outputs: ChatEvent values through `emit`.
//! Security:
//!  - The request is validated before anything is sent: roles from an enum, at most 500 messages of 100,000
//!    characters and 2 MiB in all, a model-name pattern, sampling options range-checked and unknown keys dropped
//!    (CWE-20, CWE-400, ASVS V5.1).
//!  - Only `x-nexus-*` response headers reach the window (CWE-200); stream text is parsed as JSON and never
//!    evaluated (CWE-94).
//!  - At most 4 streams at once, 16 MiB per stream, 1 MiB per line, and a stream that sends nothing for 120 s
//!    is ended (CWE-400).
//!  - Stream ids come from the OS CSPRNG (64 bits) and are checked against a pattern on cancel (CWE-330, CWE-20).
//!  - Error text from the proxy is cleaned and redacted before it is shown (CWE-209, CWE-532).
//!  - Mid-prompt injection (MPI-12): a request may ask for `inject: true`; the proxy's 128-bit injection id is kept
//!    here and never sent to the window (CWE-639, defence in depth); `chat.inject` checks the stream id pattern and
//!    caps the text at 32 KiB before posting it to the proxy's fixed loopback route (CWE-20, CWE-400, CWE-918).
//!
//! Dependencies: tokio, crate::http, crate::stream (NDJSON decoder, header filter), crate::limits.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::task::AbortHandle;
use tokio::time::timeout;

use crate::errors::{clean_upstream, BridgeError, ErrorCode};
use crate::http::{encode_body, open_request, reply_error, HttpReply, HttpRequest};
use crate::js::{grouped, js_round, number_value, utf16_len};
use crate::limits::{
    CHAT_IDLE_TIMEOUT_MS, MAX_BODY_BYTES, MAX_CHAT_MESSAGES, MAX_CHAT_MESSAGE_CHARS,
    MAX_CHAT_REQUEST_BYTES, MAX_CHAT_STREAMS, MAX_CHAT_STREAM_BYTES, MODEL_NAME, STREAM_ID,
};
use crate::rng::random_hex;
use crate::stream::{chunk_stats, chunk_text, filter_nexus_headers, ChunkStats, NdjsonDecoder};

/// Sends one event value to the window (wrapped as `{type: "chat", event}` by the app).
pub type EmitFn = Arc<dyn Fn(Value) + Send + Sync>;
/// The proxy's current port.
pub type PortFn = Arc<dyn Fn() -> u16 + Send + Sync>;

static MODEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(MODEL_NAME).expect("static pattern"));
static STREAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(STREAM_ID).expect("static pattern"));
const ROLES: [&str; 4] = ["system", "user", "assistant", "tool"];

/// Validates and normalises a chat request.
/// @returns the body to send to the proxy.
/// @throws BridgeError E_BAD_REQUEST or E_TOO_LARGE with the message the interface shows.
pub fn validate_chat_request(input: &Value) -> Result<Value, BridgeError> {
    let bad = |m: String| BridgeError::bad_request(m);
    let large = |m: String| BridgeError::new(ErrorCode::TooLarge, m);
    let Value::Object(r) = input else {
        return Err(bad("The chat request is malformed.".into()));
    };
    let model = match r.get("model") {
        Some(Value::String(m)) if MODEL_RE.is_match(m) => m.clone(),
        _ => return Err(bad("Choose a model first.".into())),
    };
    let list = match r.get("messages") {
        Some(Value::Array(a)) if !a.is_empty() => a,
        _ => return Err(bad("There is no message to send.".into())),
    };
    if list.len() > MAX_CHAT_MESSAGES {
        return Err(large(format!(
            "A conversation can send at most {MAX_CHAT_MESSAGES} messages; start a new chat."
        )));
    }
    let mut messages = Vec::with_capacity(list.len());
    let mut image_count = 0usize;
    let mut image_bytes = 0usize;
    for (i, m) in list.iter().enumerate() {
        let n = i + 1;
        // `typeof m === "object"` holds for arrays too; their role is then missing.
        let fields = match m {
            Value::Object(o) => Some(o),
            Value::Array(_) => None,
            _ => return Err(bad(format!("Message {n} is malformed."))),
        };
        let role = match fields.and_then(|o| o.get("role")) {
            Some(Value::String(role)) if ROLES.contains(&role.as_str()) => role.clone(),
            _ => return Err(bad(format!("Message {n} has an unknown role."))),
        };
        let content = match fields.and_then(|o| o.get("content")) {
            Some(Value::String(c)) => c.clone(),
            _ => return Err(bad(format!("Message {n} has no text."))),
        };
        if utf16_len(&content) > MAX_CHAT_MESSAGE_CHARS {
            return Err(large(format!(
                "Message {n} is longer than {} characters.",
                grouped(MAX_CHAT_MESSAGE_CHARS)
            )));
        }
        let mut msg = json!({ "role": role, "content": content });
        // Pictures for a vision model (2026-11-30: the chat used to send only the file names).
        if let Some(raw) = fields.and_then(|o| o.get("images")) {
            if role != "user" {
                return Err(bad(format!("Message {n}: only your own messages can carry pictures.")));
            }
            let Value::Array(list) = raw else {
                return Err(bad(format!("Message {n} has malformed pictures.")));
            };
            let mut kept = Vec::with_capacity(list.len());
            for img in list {
                image_count += 1;
                if image_count > MAX_CHAT_IMAGES {
                    return Err(large(format!("A request can carry at most {MAX_CHAT_IMAGES} pictures.")));
                }
                let Value::String(b64) = img else {
                    return Err(bad(format!("Message {n} has a malformed picture.")));
                };
                check_png_base64(b64).map_err(|e| bad(format!("Message {n}: {e}")))?;
                image_bytes += b64.len();
                if image_bytes > MAX_CHAT_IMAGE_BYTES {
                    return Err(large(format!(
                        "The pictures are larger than {} MiB in all; attach fewer or smaller pictures.",
                        MAX_CHAT_IMAGE_BYTES / (1024 * 1024)
                    )));
                }
                kept.push(Value::String(b64.clone()));
            }
            if !kept.is_empty() {
                msg["images"] = Value::Array(kept);
            }
        }
        messages.push(msg);
    }
    let mut options = Map::new();
    if let Some(raw) = r.get("options") {
        let o = match raw {
            Value::Object(o) => Some(o),
            // An array is an object in JavaScript; it has none of the option keys.
            Value::Array(_) => None,
            _ => return Err(bad("Chat options are malformed.".into())),
        };
        let mut num = |k: &str, min: f64, max: f64, int: bool| -> Result<(), BridgeError> {
            let Some(v) = o.and_then(|o| o.get(k)) else {
                return Ok(());
            };
            let x = v.as_f64().filter(|_| v.is_number());
            match x {
                Some(x) if x.is_finite() && x >= min && x <= max && (!int || x.fract() == 0.0) => {
                    options.insert(k.to_string(), number_value(x));
                    Ok(())
                }
                _ => Err(bad(format!("The option {k} is out of range."))),
            }
        };
        num("temperature", 0.0, 2.0, false)?;
        num("top_p", 0.0, 1.0, false)?;
        num("num_ctx", 128.0, 1_048_576.0, true)?;
        // Reply length (Ollama's `num_predict`; the native runtime reads it too). Without it the native runtime
        // used its server default (32 tokens), which cut desktop replies short (DEV-2 real run, 2026-12-07).
        num("num_predict", 1.0, 65_536.0, true)?;
    }
    let mut body = json!({ "model": model, "messages": messages, "stream": true });
    // MPI-12: ask the proxy to keep the stream open for mid-prompt injection (strict boolean, CWE-20).
    match r.get("inject") {
        None | Some(Value::Bool(false)) | Some(Value::Null) => {}
        Some(Value::Bool(true)) => body["nexus_inject"] = Value::Bool(true),
        Some(_) => return Err(bad("The chat request is malformed.".into())),
    }
    // DEV-18: Think's thinking budget (MPX-7 `nexus_min_think_tokens`, native runtime models only; the proxy refuses
    // it for Ollama models instead of ignoring it). Whole number 0..=16384, the runtime's cap (CWE-20, CWE-400).
    match r.get("thinkTokens") {
        None | Some(Value::Null) => {}
        Some(v) => match v.as_u64().filter(|&n| n <= MAX_THINK_TOKENS) {
            Some(0) => {}
            Some(n) => body["nexus_min_think_tokens"] = json!(n),
            None => return Err(bad("The thinking budget is out of range.".into())),
        },
    }
    // CAP-358: per-span confidence colours (native runtime models only; the proxy refuses it for Ollama models).
    // SECURITY: strict boolean, anything else is a malformed request (CWE-20).
    match r.get("confidence") {
        None | Some(Value::Bool(false)) | Some(Value::Null) => {}
        Some(Value::Bool(true)) => body["nexus_confidence"] = Value::Bool(true),
        Some(_) => return Err(bad("The chat request is malformed.".into())),
    }
    // NXDB-PC-20 finding 2 (2026-12-21): the person's pick of an NXDB store for this chat (the runtime adds that
    // store's context; `/api/chat` honours `nexus_nxdb` like `/v1/chat/completions`). SECURITY: a store NAME only,
    // `[a-z0-9_-]{1,48}` like the runtime's allow-list (never a path, CWE-22); anything else is refused (CWE-20).
    match r.get("nxdbStore") {
        None | Some(Value::Null) => {}
        Some(Value::String(n)) if n.is_empty() => {}
        Some(Value::String(n)) if valid_store_name(n) => {
            body["nexus_nxdb"] = Value::String(n.clone())
        }
        Some(_) => return Err(bad("The store name is not valid.".into())),
    }
    if !options.is_empty() {
        body["options"] = Value::Object(options);
    }
    encode_body(&body, MAX_CHAT_REQUEST_BYTES + image_bytes)?;
    Ok(body)
}

/// An NXDB store name as the runtime accepts it (`nxdb_routes::validate_store_name`): `[a-z0-9_-]{1,48}`.
fn valid_store_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 48
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Most NXDB sources one answer shows (the runtime caps them at 256; a reply cites far fewer).
const MAX_NXDB_SOURCES: usize = 32;
/// Longest source label shown (characters).
const MAX_NXDB_LABEL_CHARS: usize = 300;

/// NXDB-PC-26: the sources the runtime's NXDB store gave an answer (`nexus_nxdb` on the final frame), cleaned for
/// the window: `{"store": name, "sources": [{"n": 1, "label": "https://semver.org/#part-2"}]}`. The label is the
/// page address when the source has an `http(s)` one, else the `nxdb:` source id.
///
/// Security: the report comes from the proxy (untrusted). The store must be a valid store name, `n` a whole number
/// 1..=256, labels at most 300 characters with no control characters (no terminal escapes or line breaks), at most
/// 32 sources; anything else is dropped, never guessed (CWE-20, CWE-117, CWE-400). The window shows labels as
/// text only.
pub fn nxdb_report(v: Option<&Value>) -> Option<Value> {
    let v = v?.as_object()?;
    let store = v.get("store")?.as_str().filter(|n| valid_store_name(n))?;
    let clean = |t: &str| -> Option<String> {
        (!t.is_empty() && t.chars().count() <= MAX_NXDB_LABEL_CHARS && !t.chars().any(char::is_control))
            .then(|| t.to_string())
    };
    let sources: Vec<Value> = v
        .get("sources")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|s| {
                    let n = s.get("n")?.as_u64().filter(|n| (1..=256).contains(n))?;
                    let cite = s
                        .get("cite")
                        .and_then(Value::as_str)
                        .filter(|c| c.starts_with("https://") || c.starts_with("http://"))
                        .and_then(clean);
                    let label = cite.or_else(|| s.get("source").and_then(Value::as_str).and_then(clean))?;
                    Some(json!({ "n": n, "label": label }))
                })
                .take(MAX_NXDB_SOURCES)
                .collect()
        })
        .unwrap_or_default();
    let mut out = json!({ "store": store, "sources": sources });
    // NXDB-PC-26: an automatic store the runtime skipped (`store_missing`, ...): allow-listed code only (CWE-117).
    if let Some(code) = v
        .get("skipped")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty() && c.len() <= 48 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    {
        out["skipped"] = json!(code);
    }
    Some(out)
}

/// DEV-18: largest thinking budget a chat asks for (the runtime's and proxy's `MAX_MIN_THINK_TOKENS`).
pub const MAX_THINK_TOKENS: u64 = 16384;

/// Most pictures one chat request carries (the runtime reads at most 8, `engine::MAX_CHAT_IMAGES`).
pub const MAX_CHAT_IMAGES: usize = 8;
/// Most base64 bytes of pictures in one request (text and pictures together stay within the 8 MiB window message cap).
pub const MAX_CHAT_IMAGE_BYTES: usize = 6 * 1024 * 1024;

/// Checks that a picture is plain base64 of a PNG file (the native vision runtime decodes PNG only; the page
/// re-encodes other pictures as PNG before sending).
/// Security: strict alphabet, padding and length checks, and the PNG signature in the first bytes; the runtime
/// decodes it again with its own bounded decoder (CWE-20, CWE-400).
pub fn check_png_base64(b64: &str) -> Result<(), &'static str> {
    if b64.is_empty() || b64.len() % 4 != 0 {
        return Err("a picture is not valid base64.");
    }
    let body = b64.trim_end_matches('=');
    if b64.len() - body.len() > 2
        || !body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    {
        return Err("a picture is not valid base64.");
    }
    // "iVBORw0KGgo" is the base64 of the 8-byte PNG signature 89 50 4E 47 0D 0A 1A 0A.
    if !b64.starts_with("iVBORw0KGgo") {
        return Err("pictures must be PNG (the app converts other pictures before sending).");
    }
    Ok(())
}

/// Limits of the stream manager (shortened in tests).
#[derive(Clone, Copy, Debug)]
pub struct ChatLimits {
    pub max_streams: usize,
    pub max_bytes: usize,
    pub idle: Duration,
}

impl Default for ChatLimits {
    fn default() -> Self {
        ChatLimits {
            max_streams: MAX_CHAT_STREAMS,
            max_bytes: MAX_CHAT_STREAM_BYTES,
            idle: Duration::from_millis(CHAT_IDLE_TIMEOUT_MS),
        }
    }
}

struct Slot {
    ended: AtomicBool,
    abort: Mutex<Option<AbortHandle>>,
    /// MPI-12: the proxy's injection session id (32 hex) once its first line arrived. Never sent to the window.
    inject_id: Mutex<Option<String>>,
}

/// Largest injected text (bytes), the same cap as the proxy and runtime (`CWE-400`).
pub const MAX_INJECT_BYTES: usize = 32 * 1024;

/// Most `injected` events one stream announces from the last line's `nexus_injections_applied` (MPI-12, CWE-400).
const MAX_ANNOUNCED_INJECTIONS: usize = 64;

/// Largest `keepChars` passed to the window on a rollback: the window's own cap on one reply's text (`lib/chat.ts`).
const MAX_ROLLBACK_KEEP_CHARS: u64 = 1_000_000;

/// CAP-358: most confidence spans taken from one stream line (the runtime sends at most one per token of the piece,
/// plus one; a piece is at most a few lines because the content gate releases text by sentence).
const MAX_EPISTEMIC_SPANS_PER_LINE: usize = 512;

/// CAP-358: validates the `nexus_epistemic` spans of one stream line and returns the ones the window may colour.
///
/// Each span is `{start, end, h}` in characters (code points) of this stream's text, `h` one of green / yellow /
/// red. `o` (origin: copy_span / compute_trap / verified_tool / inferred) and `p` (support probability) are passed
/// on when they are valid.
///
/// Security: the spans come from the proxy (untrusted). Allow-listed colour and origin words, whole numbers with
/// `start < end <= 1,000,000` (the window's text cap), at most 512 spans a line, and `p` must be finite in 0..=1;
/// anything else is dropped, never guessed (CWE-20, CWE-400).
pub fn epistemic_spans(v: Option<&Value>) -> Vec<Value> {
    let Some(Value::Array(items)) = v else {
        return Vec::new();
    };
    items
        .iter()
        .take(MAX_EPISTEMIC_SPANS_PER_LINE)
        .filter_map(|it| {
            let start = it.get("start")?.as_u64()?;
            let end = it.get("end")?.as_u64()?;
            if start >= end || end > MAX_ROLLBACK_KEEP_CHARS {
                return None;
            }
            let h = match it.get("h")?.as_str()? {
                "green" => "green",
                "yellow" => "yellow",
                "red" => "red",
                _ => return None,
            };
            let mut out = json!({ "start": start, "end": end, "highlight": h });
            if let Some(o) = it.get("o").and_then(Value::as_str).filter(|o| {
                matches!(*o, "copy_span" | "compute_trap" | "verified_tool" | "inferred")
            }) {
                out["origin"] = json!(o);
            }
            if let Some(p) = it.get("p").and_then(Value::as_f64).filter(|p| p.is_finite() && (0.0..=1.0).contains(p)) {
                out["p"] = json!(p);
            }
            Some(out)
        })
        .collect()
}

/// True for a proxy injection id (32 lowercase hex characters).
fn valid_inject_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn stats_value(s: &ChunkStats) -> Value {
    let n = |v: Option<f64>| v.map(number_value).unwrap_or(Value::Null);
    json!({ "promptTokens": n(s.prompt_tokens), "completionTokens": n(s.completion_tokens), "totalMs": n(s.total_ms) })
}

fn empty_stats() -> Value {
    json!({ "promptTokens": null, "completionTokens": null, "totalMs": null })
}

/// Decodes UTF-8 across chunk boundaries: incomplete sequences at the end of a chunk wait for the next one.
#[derive(Default)]
struct Utf8Carry {
    pending: Vec<u8>,
}

impl Utf8Carry {
    fn push(&mut self, chunk: &[u8]) -> String {
        self.pending.extend_from_slice(chunk);
        let valid_up_to = match std::str::from_utf8(&self.pending) {
            Ok(_) => self.pending.len(),
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            Err(_) => self.pending.len(),
        };
        let rest = self.pending.split_off(valid_up_to);
        let text = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending = rest;
        text
    }

    fn finish(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.pending)).into_owned()
    }
}

/// Every open chat stream.
pub struct ChatStreams {
    proxy_port: PortFn,
    emit: EmitFn,
    limits: ChatLimits,
    streams: Mutex<HashMap<String, Arc<Slot>>>,
}

impl ChatStreams {
    pub fn new(proxy_port: PortFn, emit: EmitFn, limits: ChatLimits) -> Arc<Self> {
        Arc::new(ChatStreams {
            proxy_port,
            emit,
            limits,
            streams: Mutex::new(HashMap::new()),
        })
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Slot>>> {
        self.streams.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Number of open streams (diagnostics, tests).
    pub fn open(&self) -> usize {
        self.map().len()
    }

    /// Starts a stream and returns `{ok: true, streamId}` before any event is sent, or `{ok: false, error}` for
    /// validation failures and when too many streams are open.
    pub fn start(self: &Arc<Self>, input: &Value) -> Value {
        let body = match validate_chat_request(input) {
            Ok(b) => b,
            Err(e) => return json!({ "ok": false, "error": e.message }),
        };
        let mut map = self.map();
        if map.len() >= self.limits.max_streams {
            return json!({ "ok": false, "error": format!("At most {} replies can stream at once. Wait for one to finish.", self.limits.max_streams) });
        }
        // SECURITY: unguessable stream ids (CWE-330).
        let Ok(hex) = random_hex(8) else {
            return json!({ "ok": false, "error": "The chat request is malformed." });
        };
        let id = format!("stream_{hex}");
        let slot = Arc::new(Slot {
            ended: AtomicBool::new(false),
            abort: Mutex::new(None),
            inject_id: Mutex::new(None),
        });
        map.insert(id.clone(), slot.clone());
        drop(map);
        let me = Arc::clone(self);
        let (task_id, task_slot) = (id.clone(), slot.clone());
        let handle = tokio::spawn(async move {
            // Let the reply to chat.start leave first; the interface also buffers early events.
            tokio::task::yield_now().await;
            me.run(&task_id, &task_slot, body).await;
        });
        *slot.abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.abort_handle());
        json!({ "ok": true, "streamId": id })
    }

    /// Ends a stream once: removes it, optionally stops its task, and sends the final event.
    fn finish(&self, id: &str, slot: &Slot, event: Value, stop_task: bool) {
        if slot.ended.swap(true, Ordering::SeqCst) {
            return;
        }
        self.map().remove(id);
        if stop_task {
            if let Some(h) = slot.abort.lock().unwrap_or_else(|e| e.into_inner()).take() {
                h.abort();
            }
        }
        (self.emit)(event);
    }

    async fn run(&self, id: &str, slot: &Slot, body: Value) {
        let idle = self.limits.idle;
        let idle_secs = js_round(idle.as_millis() as f64 / 1000.0).max(1.0);
        let error = |text: String| json!({ "streamId": id, "type": "error", "error": text });
        let idle_message = || {
            error(format!(
                "No reply for {idle_secs} seconds; the request was stopped."
            ))
        };
        let mut req = HttpRequest::new((self.proxy_port)(), "POST", "/api/chat", Some(body));
        req.body_max_bytes = MAX_CHAT_REQUEST_BYTES.max(MAX_BODY_BYTES);
        // The connection timeout sits a little after the idle limit, so a silent proxy ends with the idle message.
        req.timeout = idle + Duration::from_secs(5);
        let mut res = match timeout(idle, open_request(&req)).await {
            Err(_) => return self.finish(id, slot, idle_message(), false),
            Ok(Err(e)) => return self.finish(id, slot, error(e.message), false),
            Ok(Ok(r)) => r,
        };
        if slot.ended.load(Ordering::SeqCst) {
            return;
        }
        if !(200..300).contains(&res.status) {
            // Up to 64 KiB of the error body is enough for its message.
            let mut text = Vec::new();
            while text.len() <= 64 * 1024 {
                match timeout(idle, res.next_chunk()).await {
                    Ok(Ok(Some(c))) => text.extend_from_slice(&c),
                    _ => break,
                }
            }
            let reply = HttpReply {
                status: res.status,
                headers: vec![],
                content_type: res.content_type.clone(),
                text: String::from_utf8_lossy(&text).into_owned(),
            };
            let mut event = error(reply_error(&reply).message);
            // SHP-15: a used-up plan or credit is typed, so the window can offer the two choices instead of "failed".
            let wait = res.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("retry-after"));
            if let Some(l) = crate::usage_limit::from_reply(reply.status, wait.map(|(_, v)| v.as_str()), &text) {
                event["error"] = json!(l.message());
                event["limit"] = json!({ "code": l.code, "retryAfter": l.retry_after });
            }
            return self.finish(id, slot, event, false);
        }
        let headers =
            filter_nexus_headers(res.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        (self.emit)(json!({ "streamId": id, "type": "meta", "headers": headers }));
        let mut decoder = NdjsonDecoder::new();
        let mut utf8 = Utf8Carry::default();
        let mut total = 0usize;
        let mut saw_done = false;
        // MPI-12: injections the stream announced with a `nexus_injected` line (the proxy's restart mode). The native
        // runtime reports its applied injections only on the last line (`nexus_injections_applied`), so the ones not
        // announced yet are announced there, once each, before `done`.
        let announced = std::sync::atomic::AtomicUsize::new(0);
        let handle = |obj: Map<String, Value>, saw_done: &mut bool| -> bool {
            if slot.ended.load(Ordering::SeqCst) {
                return false;
            }
            let failure = match obj.get("error") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(e @ (Value::Object(_) | Value::Array(_))) => Some(
                    e.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                ),
                _ => None,
            };
            if let Some(msg) = failure {
                let text = clean_upstream(&msg);
                let mut event = error(if text.is_empty() {
                    "The model stopped with an error.".into()
                } else {
                    text
                });
                // SHP-15: the same, for a service that reports it inside the stream (exact codes only).
                if let Some(code) = obj.get("error").and_then(|e| crate::usage_limit::code_in(&json!({ "error": e }))) {
                    event["limit"] = json!({ "code": code, "retryAfter": null });
                }
                self.finish(id, slot, event, false);
                return false;
            }
            // MPI-12: the proxy's first line of an injectable stream carries its session id and mode.
            if let Some(Value::String(sid)) = obj.get("nexus_session") {
                if valid_inject_id(sid) {
                    *slot.inject_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(sid.clone());
                    let mode = match obj.get("nexus_inject_mode").and_then(Value::as_str) {
                        Some("native") => "native",
                        _ => "restart",
                    };
                    (self.emit)(json!({ "streamId": id, "type": "inject-ready", "mode": mode }));
                }
            }
            if let Some(inj) = obj.get("nexus_injected") {
                let mode = if inj.get("mode").and_then(Value::as_str) == Some("native") { "native" } else { "restart" };
                (self.emit)(json!({ "streamId": id, "type": "injected", "mode": mode }));
                announced.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(Value::Array(applied)) = obj.get("nexus_injections_applied") {
                // SECURITY: the count comes from the proxy (untrusted); it is capped so a huge array cannot flood the
                // window with events (CWE-400). The positions themselves are not forwarded.
                let total = applied.len().min(MAX_ANNOUNCED_INJECTIONS);
                for _ in announced.load(Ordering::SeqCst)..total {
                    (self.emit)(json!({ "streamId": id, "type": "injected", "mode": "native" }));
                }
                announced.fetch_max(total, Ordering::SeqCst);
            }
            // RCR-6 follow-up: the runtime rolled the answer back after an undo; the window keeps only the first
            // `keep_chars` characters of what this stream sent. SECURITY: the number comes from the proxy (untrusted)
            // and must be a plain non-negative integer; it is capped to the window's own text cap (CWE-20, CWE-400).
            if let Some(n) = obj.get("nexus_rollback").and_then(|r| r.get("keep_chars")).and_then(Value::as_u64) {
                let keep = n.min(MAX_ROLLBACK_KEEP_CHARS);
                (self.emit)(json!({ "streamId": id, "type": "rollback", "keepChars": keep }));
            }
            // MPX-5: a queued follow-up entered after the answer ended; its answer starts here. The runtime says where in
            // the characters sent so far (`at_chars`); the proxy's restart mode starts it with the next text.
            // SECURITY: untrusted number, plain non-negative integer, capped like a rollback (CWE-20, CWE-400).
            if let Some(f) = obj.get("nexus_follow_up") {
                let at = f.get("at_chars").and_then(Value::as_u64).map(|n| n.min(MAX_ROLLBACK_KEEP_CHARS));
                (self.emit)(json!({ "streamId": id, "type": "follow-up", "atChars": at }));
            }
            let text = chunk_text(&obj);
            if !text.is_empty() {
                (self.emit)(json!({ "streamId": id, "type": "delta", "content": text }));
            }
            // CAP-358: confidence colours for text this stream already sent (after the delta they describe).
            let spans = epistemic_spans(obj.get("nexus_epistemic"));
            if !spans.is_empty() {
                (self.emit)(json!({ "streamId": id, "type": "epistemic", "spans": spans }));
            }
            if obj.get("done") == Some(&Value::Bool(true)) {
                *saw_done = true;
                // MPX-5: follow-ups that could not be attached (the answer was cut); capped count (CWE-400).
                let dropped = obj
                    .get("nexus_follow_ups_dropped")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(MAX_ANNOUNCED_INJECTIONS as u64);
                let mut done = json!({ "streamId": id, "type": "done", "stats": stats_value(&chunk_stats(&obj)), "followUpsDropped": dropped });
                // NXDB-PC-26: the store's sources for this answer, cleaned (see `nxdb_report`).
                if let Some(r) = nxdb_report(obj.get("nexus_nxdb")) {
                    done["nxdb"] = r;
                }
                // NXDB-PC-26: say when the reply stopped at its token limit (Ollama / runtime `done_reason`).
                // SECURITY: only the fixed word `length` is passed on, never upstream text (CWE-20, CWE-117).
                if obj.get("done_reason").and_then(Value::as_str) == Some("length") {
                    done["stopReason"] = json!("length");
                }
                self.finish(id, slot, done, false);
                return false;
            }
            true
        };
        loop {
            let chunk = match timeout(idle, res.next_chunk()).await {
                Err(_) => return self.finish(id, slot, idle_message(), false),
                Ok(Err(_)) => {
                    return self.finish(
                        id,
                        slot,
                        error("The connection to the proxy was lost.".into()),
                        false,
                    )
                }
                Ok(Ok(None)) => break,
                Ok(Ok(Some(c))) => c,
            };
            if slot.ended.load(Ordering::SeqCst) {
                return;
            }
            total += chunk.len();
            // SECURITY: per-stream cap (CWE-400).
            if total > self.limits.max_bytes {
                let mib = js_round(self.limits.max_bytes as f64 / (1024.0 * 1024.0));
                return self.finish(
                    id,
                    slot,
                    error(format!(
                        "The reply was longer than {mib} MiB and was stopped."
                    )),
                    false,
                );
            }
            match decoder.push(&utf8.push(&chunk)) {
                Ok(objs) => {
                    for obj in objs {
                        if !handle(obj, &mut saw_done) {
                            return;
                        }
                    }
                }
                Err(_) => {
                    return self.finish(
                        id,
                        slot,
                        error(
                            "The proxy sent a line longer than 1 MiB; the reply was stopped."
                                .into(),
                        ),
                        false,
                    )
                }
            }
        }
        let tail = utf8.finish();
        let mut rest = match decoder.push(&tail) {
            Ok(objs) => objs,
            Err(_) => {
                return self.finish(
                    id,
                    slot,
                    error("The proxy sent a line longer than 1 MiB; the reply was stopped.".into()),
                    false,
                )
            }
        };
        rest.extend(decoder.flush());
        for obj in rest {
            if !handle(obj, &mut saw_done) {
                return;
            }
        }
        if !saw_done {
            self.finish(
                id,
                slot,
                json!({ "streamId": id, "type": "done", "stats": empty_stats() }),
                false,
            );
        }
    }

    /// Cancels a stream; the window gets a final `done` event with empty stats.
    /// @throws BridgeError E_BAD_REQUEST for an id that does not have the stream-id format.
    pub fn cancel(&self, stream_id: Option<&Value>) -> Result<(), BridgeError> {
        let id = match stream_id {
            Some(Value::String(s)) if STREAM_RE.is_match(s) => s.as_str(),
            _ => return Err(BridgeError::bad_request("Unknown stream.")),
        };
        let Some(slot) = self.map().get(id).cloned() else {
            return Ok(());
        };
        self.finish(
            id,
            &slot,
            json!({ "streamId": id, "type": "done", "stats": empty_stats() }),
            true,
        );
        Ok(())
    }

    /// Adds a user turn to a reply that is still streaming (MPI-12) through the proxy's
    /// `POST /api/nexus/sessions/{id}/inject`. Returns `{ok: true, mode, when}` or `{ok: false, error}`.
    ///
    /// MPX-5: `options` may carry `as` (`"user_turn"` default, or `"context"`: a context update the model folds into
    /// the answer it is writing) and `when` (`"now"` default, or `"after_answer"`: a follow-up sent when the answer
    /// ends, answered in the same stream). Both are allow-listed here before anything is sent.
    ///
    /// Security: the stream id must match the stream-id pattern and be open; the text must be 1..=32 KiB; the
    /// proxy id never leaves the shell; the request goes only to the local proxy's fixed route (CWE-20, CWE-400,
    /// CWE-639, CWE-918).
    pub async fn inject(&self, stream_id: Option<&Value>, content: Option<&Value>, options: Option<&Value>) -> Value {
        let refuse = |m: &str| json!({ "ok": false, "error": m });
        // SECURITY: allow-listed options; anything else is refused, never passed on (CWE-20).
        let pick = |key: &str, allowed: &[&'static str]| -> Result<&'static str, ()> {
            match options.and_then(|o| o.get(key)) {
                None | Some(Value::Null) => Ok(allowed[0]),
                Some(Value::String(s)) => allowed.iter().copied().find(|a| a == s).ok_or(()),
                _ => Err(()),
            }
        };
        let Ok(as_mode) = pick("as", &["user_turn", "context"]) else {
            return refuse("Unknown way to add the message.");
        };
        let Ok(when) = pick("when", &["now", "boundary", "after_answer"]) else {
            return refuse("Unknown time to add the message.");
        };
        // SECURITY: bounded integer budget extension (MPX-2 / MPX-5, CWE-20, CWE-400).
        let extend_tokens: Option<u64> = match options.and_then(|o| o.get("extendTokens")) {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64() {
                Some(n) if n <= 8192 && v.as_f64().is_none_or(|f| f.fract() == 0.0) => {
                    if n > 0 { Some(n) } else { None }
                }
                _ => return refuse("extendTokens must be a whole number from 0 to 8192."),
            },
        };
        let id = match stream_id {
            Some(Value::String(s)) if STREAM_RE.is_match(s) => s.clone(),
            _ => return refuse("Unknown stream."),
        };
        let text = match content {
            Some(Value::String(t)) if !t.trim().is_empty() && t.len() <= MAX_INJECT_BYTES => t.clone(),
            Some(Value::String(t)) if t.len() > MAX_INJECT_BYTES => {
                return refuse("The added message is longer than 32 KiB.")
            }
            _ => return refuse("There is no message to add."),
        };
        let Some(slot) = self.map().get(&id).cloned() else {
            return refuse("This reply has already finished.");
        };
        let Some(sid) = slot.inject_id.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return refuse("This reply cannot take an added message (it was not started for it, or it has not started yet).");
        };
        let path = format!("/api/nexus/sessions/{sid}/inject");
        let mut payload = json!({ "content": text, "as": as_mode, "when": when });
        if let Some(ext) = extend_tokens {
            payload["extend_tokens"] = json!(ext);
        }
        let mut req = HttpRequest::new((self.proxy_port)(), "POST", &path, Some(payload));
        // The proxy may hold an early message up to 60 s until the runtime's side is open (MPI-12 PC run 3).
        req.timeout = Duration::from_secs(75);
        match crate::http::request(&req).await {
            Ok(reply) if (200..300).contains(&reply.status) => {
                // A restart-mode follow-up is labelled `follow_up` by the proxy; it is still a restart-mode stream.
                let mode = serde_json::from_str::<Value>(&reply.text)
                    .ok()
                    .and_then(|v| v.get("mode").and_then(Value::as_str).map(str::to_string))
                    .filter(|m| m == "native" || m == "restart")
                    .unwrap_or_else(|| "restart".into());
                json!({ "ok": true, "mode": mode, "when": when })
            }
            Ok(reply) if reply.status == 404 => refuse("This reply has already finished."),
            Ok(reply) => json!({ "ok": false, "error": reply_error(&reply).message }),
            Err(e) => json!({ "ok": false, "error": e.message }),
        }
    }

    /// Takes back the last message added to a reply that is still streaming (RCR-6 follow-up) through the proxy's
    /// `POST /api/nexus/sessions/{id}/undo`. Returns `{ok: true, undo: "dequeued" | "scheduled"}` or
    /// `{ok: false, error}`. `dequeued`: the message never entered the answer. `scheduled`: the runtime rolls back
    /// and the stream then sends a `rollback` event with how much text to keep.
    ///
    /// Security: the same checks as `inject`: stream id pattern, open stream, proxy id kept in the shell, fixed
    /// local route; the outcome is allow-listed before it reaches the window (CWE-20, CWE-639, CWE-918).
    pub async fn undo(&self, stream_id: Option<&Value>) -> Value {
        let refuse = |m: &str| json!({ "ok": false, "error": m });
        let id = match stream_id {
            Some(Value::String(s)) if STREAM_RE.is_match(s) => s.clone(),
            _ => return refuse("Unknown stream."),
        };
        let Some(slot) = self.map().get(&id).cloned() else {
            return refuse("This reply has already finished.");
        };
        let Some(sid) = slot.inject_id.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return refuse("This reply has no added message to take back.");
        };
        let path = format!("/api/nexus/sessions/{sid}/undo");
        let mut req = HttpRequest::new((self.proxy_port)(), "POST", &path, None);
        req.timeout = Duration::from_secs(30);
        match crate::http::request(&req).await {
            Ok(reply) if (200..300).contains(&reply.status) => {
                match serde_json::from_str::<Value>(&reply.text)
                    .ok()
                    .and_then(|v| v.get("undo").and_then(Value::as_str).map(str::to_string))
                {
                    Some(u) if u == "dequeued" || u == "scheduled" => json!({ "ok": true, "undo": u }),
                    _ => refuse("The proxy gave an unexpected answer."),
                }
            }
            Ok(reply) if reply.status == 404 => refuse("This reply has already finished."),
            Ok(reply) => json!({ "ok": false, "error": reply_error(&reply).message }),
            Err(e) => json!({ "ok": false, "error": e.message }),
        }
    }

    /// Ends every stream (app quit).
    pub fn cancel_all(&self) {
        let all: Vec<(String, Arc<Slot>)> = self
            .map()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (id, slot) in all {
            self.finish(
                &id,
                &slot,
                json!({ "streamId": id, "type": "done", "stats": empty_stats() }),
                true,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::testserver::serve;

    fn collector() -> (EmitFn, Arc<Mutex<Vec<Value>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (Arc::new(move |v| s.lock().unwrap().push(v)), seen)
    }

    async fn wait_done(seen: &Arc<Mutex<Vec<Value>>>) -> Vec<Value> {
        for _ in 0..400 {
            let v = seen.lock().unwrap().clone();
            if v.iter()
                .any(|e| e["type"] == "done" || e["type"] == "error")
            {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("stream did not end: {:?}", seen.lock().unwrap());
    }

    #[test]
    fn pictures_must_be_png_base64_on_user_messages_within_the_caps() {
        // A 1x1 PNG.
        let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        let ok = json!({"model": "gemma3:4b", "messages": [{"role": "user", "content": "what is this?", "images": [png]}]});
        let body = validate_chat_request(&ok).unwrap();
        assert_eq!(body["messages"][0]["images"][0], png);
        let msg = |v: Value| validate_chat_request(&v).unwrap_err().message;
        let with = |role: &str, imgs: Value| json!({"model": "m", "messages": [{"role": role, "content": "x", "images": imgs}]});
        assert!(msg(with("assistant", json!([png]))).contains("only your own messages"));
        assert!(msg(with("user", json!("x"))).contains("malformed pictures"));
        assert!(msg(with("user", json!([1]))).contains("malformed picture"));
        // A JPEG (base64 of FF D8 FF) and broken base64 are refused.
        assert!(msg(with("user", json!(["/9j/4AAQ"]))).contains("must be PNG"));
        assert!(msg(with("user", json!(["iVBORw0KGgo$"]))).contains("not valid base64"));
        assert!(msg(with("user", json!(["iVBORw0KGgoAA"]))).contains("not valid base64"));
        let nine: Vec<&str> = vec![png; MAX_CHAT_IMAGES + 1];
        assert!(msg(with("user", json!(nine))).contains("at most 8 pictures"));
        let big = format!("iVBORw0KGgo{}", "A".repeat(MAX_CHAT_IMAGE_BYTES));
        let big = format!("{big}{}", "A".repeat((4 - big.len() % 4) % 4));
        assert!(msg(with("user", json!([big]))).contains("larger than 6 MiB"));
        // Without pictures nothing changes: no `images` key is added.
        let plain = validate_chat_request(&json!({"model": "m", "messages": [{"role": "user", "content": "x", "images": []}]})).unwrap();
        assert!(plain["messages"][0].get("images").is_none());
    }

    #[test]
    fn nxdb_sources_are_cleaned_for_the_window() {
        let r = nxdb_report(Some(&json!({
            "store": "web",
            "sources": [
                {"n": 1, "cite": "https://semver.org/#part-2", "source": "nxdb:web/a#4"},
                {"n": 2, "source": "nxdb:web/a#9"},
                {"n": 3, "cite": "javascript:alert(1)", "source": "nxdb:web/a#10"},
                {"n": 4, "cite": "https://x.example/\u{1b}[2J", "source": "bad\nline"},
                {"n": 0, "source": "nxdb:web/a#1"},
                {"n": "5", "source": "nxdb:web/a#1"}
            ]
        })))
        .unwrap();
        assert_eq!(r["store"], "web");
        let labels: Vec<&str> = r["sources"].as_array().unwrap().iter().map(|s| s["label"].as_str().unwrap()).collect();
        // SECURITY: non-http links fall back to the source id; control characters and bad numbers are dropped.
        assert_eq!(labels, vec!["https://semver.org/#part-2", "nxdb:web/a#9", "nxdb:web/a#10"]);
        assert!(nxdb_report(Some(&json!({"store": "../x", "sources": []}))).is_none());
        let r = nxdb_report(Some(&json!({"store": "web", "skipped": "store_missing", "sources": []}))).unwrap();
        assert_eq!(r["skipped"], "store_missing");
        let r = nxdb_report(Some(&json!({"store": "web", "skipped": "x\ny", "sources": []}))).unwrap();
        assert!(r.get("skipped").is_none());
        assert!(nxdb_report(None).is_none());
        let many: Vec<Value> = (1..=100).map(|n| json!({"n": n, "source": "nxdb:s#1"})).collect();
        let r = nxdb_report(Some(&json!({"store": "web", "sources": many}))).unwrap();
        assert_eq!(r["sources"].as_array().unwrap().len(), MAX_NXDB_SOURCES);
    }

    #[test]
    fn an_nxdb_store_pick_is_a_name_only() {
        let req = |n: Value| json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "nxdbStore": n});
        let b = validate_chat_request(&req(json!("semver-docs_2"))).unwrap();
        assert_eq!(b["nexus_nxdb"], "semver-docs_2");
        for none in [json!(""), Value::Null] {
            assert!(validate_chat_request(&req(none)).unwrap().get("nexus_nxdb").is_none());
        }
        // SECURITY: paths, upper case, over-long names and non-strings are refused (CWE-22, CWE-20).
        for bad in [json!("../x"), json!("a/b"), json!("Docs"), json!("x".repeat(49)), json!(3), json!(["a"])] {
            assert!(validate_chat_request(&req(bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn think_budget_is_passed_as_the_runtime_field_and_bounded() {
        let req = |t: Value| json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "thinkTokens": t});
        assert_eq!(validate_chat_request(&req(json!(1024))).unwrap()["nexus_min_think_tokens"], json!(1024));
        assert!(validate_chat_request(&req(json!(0))).unwrap().get("nexus_min_think_tokens").is_none());
        assert!(validate_chat_request(&req(Value::Null)).unwrap().get("nexus_min_think_tokens").is_none());
        let np = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "options": {"num_predict": 2048}});
        assert_eq!(validate_chat_request(&np).unwrap()["options"]["num_predict"], json!(2048));
        for bad in [json!(0), json!(65537), json!(2.5)] {
            let r = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "options": {"num_predict": bad}});
            assert!(validate_chat_request(&r).is_err());
        }
        for bad in [json!(16385), json!(-1), json!(1.5), json!("1024"), json!(true)] {
            assert_eq!(validate_chat_request(&req(bad)).unwrap_err().message, "The thinking budget is out of range.");
        }
    }

    #[test]
    fn validates_like_the_typescript_code() {
        let ok = json!({"model": "llama3.2", "messages": [{"role": "user", "content": "hi", "extra": 1}], "options": {"temperature": 0.5, "seed": 3}});
        assert_eq!(
            validate_chat_request(&ok).unwrap(),
            json!({"model": "llama3.2", "messages": [{"role": "user", "content": "hi"}], "stream": true, "options": {"temperature": 0.5}})
        );
        let msg = |v: Value| validate_chat_request(&v).unwrap_err().message;
        assert_eq!(msg(json!([])), "The chat request is malformed.");
        assert_eq!(
            msg(json!({"model": "a b", "messages": []})),
            "Choose a model first."
        );
        assert_eq!(
            msg(json!({"model": "m", "messages": []})),
            "There is no message to send."
        );
        assert_eq!(
            msg(json!({"model": "m", "messages": [[]]})),
            "Message 1 has an unknown role."
        );
        assert_eq!(
            msg(json!({"model": "m", "messages": [1]})),
            "Message 1 is malformed."
        );
        assert_eq!(
            msg(json!({"model": "m", "messages": [{"role": "user"}]})),
            "Message 1 has no text."
        );
        assert_eq!(
            msg(
                json!({"model": "m", "messages": [{"role": "user", "content": "x".repeat(100_001)}]})
            ),
            "Message 1 is longer than 100,000 characters."
        );
        assert_eq!(
            msg(
                json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "options": null})
            ),
            "Chat options are malformed."
        );
        assert_eq!(
            msg(
                json!({"model": "m", "messages": [{"role": "user", "content": "x"}], "options": {"num_ctx": 1.5}})
            ),
            "The option num_ctx is out of range."
        );
        assert_eq!(grouped(1_048_576), "1,048,576");
    }

    #[tokio::test]
    async fn streams_deltas_and_done() {
        let (port, _) = serve(|_| {
            let body = "{\"message\":{\"content\":\"Hel\"}}\n{\"message\":{\"content\":\"lo \u{e9}\"}}\n{\"done\":true,\"prompt_eval_count\":3,\"eval_count\":4}\n";
            // Cut inside the two bytes of "é".
            let cut = body.find('\u{e9}').unwrap() + 1;
            vec![
                b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nx-nexus-tokens-saved: 12\r\nset-cookie: a=b\r\nconnection: close\r\n\r\n".to_vec(),
                body.as_bytes()[..cut].to_vec(),
                body.as_bytes()[cut..].to_vec(),
            ]
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        let r =
            chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}));
        assert_eq!(r["ok"], true);
        let events = wait_done(&seen).await;
        let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(types, vec!["meta", "delta", "delta", "done"]);
        assert_eq!(events[0]["headers"], json!({"x-nexus-tokens-saved": "12"}));
        assert_eq!(
            events[2]["content"], "lo é",
            "a character split across reads is kept whole"
        );
        assert_eq!(events[3]["stats"]["promptTokens"], 3);
        assert!(events[3].get("stopReason").is_none() && events[3].get("nxdb").is_none());
        assert_eq!(chats.open(), 0);
    }

    /// NXDB-PC-26: a reply cut at its token limit says so, and the store's cleaned sources ride on `done`.
    #[tokio::test]
    async fn done_carries_the_token_limit_and_nxdb_sources() {
        let (port, _) = serve(|_| {
            let body = "{\"message\":{\"content\":\"<think>hmm\"}}\n{\"done\":true,\"done_reason\":\"length\",\"nexus_nxdb\":{\"store\":\"web\",\"sources\":[{\"n\":1,\"cite\":\"https://semver.org/#part-2\",\"source\":\"nxdb:web/a#4\"}]}}\n";
            vec![
                b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec(),
                body.as_bytes().to_vec(),
            ]
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        let r = chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}));
        assert_eq!(r["ok"], true);
        let events = wait_done(&seen).await;
        let done = events.iter().find(|e| e["type"] == "done").unwrap();
        assert_eq!(done["stopReason"], "length");
        assert_eq!(done["nxdb"], json!({"store": "web", "sources": [{"n": 1, "label": "https://semver.org/#part-2"}]}));
    }

    /// CAP-358: `confidence: true` becomes `nexus_confidence`, and a line's `nexus_epistemic` spans reach the window
    /// as an `epistemic` event after its delta, validated (bad colours, ranges and probabilities are dropped).
    #[tokio::test]
    async fn confidence_spans_are_requested_validated_and_forwarded() {
        let base = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
        let mut on = base.clone();
        on["confidence"] = json!(true);
        assert_eq!(validate_chat_request(&on).unwrap()["nexus_confidence"], true);
        assert!(validate_chat_request(&base).unwrap().get("nexus_confidence").is_none());
        let mut bad = base.clone();
        bad["confidence"] = json!("yes");
        assert!(validate_chat_request(&bad).is_err());

        let (port, _) = serve(|_| {
            let body = concat!(
                "{\"message\":{\"content\":\"Paris\"},\"nexus_epistemic\":[",
                "{\"start\":0,\"end\":5,\"h\":\"green\",\"o\":\"copy_span\",\"p\":0.9},",
                "{\"start\":5,\"end\":5,\"h\":\"red\"},",
                "{\"start\":0,\"end\":2,\"h\":\"<script>\"},",
                "{\"start\":0,\"end\":99999999,\"h\":\"red\"},",
                "{\"start\":1,\"end\":3,\"h\":\"yellow\",\"o\":\"evil\",\"p\":7}]}\n",
                "{\"done\":true}\n"
            );
            vec![
                b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec(),
                body.as_bytes().to_vec(),
            ]
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        assert_eq!(chats.start(&on)["ok"], true);
        let events = wait_done(&seen).await;
        let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(types, vec!["meta", "delta", "epistemic", "done"]);
        assert_eq!(
            events[2]["spans"],
            json!([
                {"start": 0, "end": 5, "highlight": "green", "origin": "copy_span", "p": 0.9},
                {"start": 1, "end": 3, "highlight": "yellow"}
            ])
        );
        let many: Vec<Value> = (0..1000).map(|i| json!({"start": i, "end": i + 1, "h": "red"})).collect();
        assert_eq!(epistemic_spans(Some(&Value::Array(many))).len(), MAX_EPISTEMIC_SPANS_PER_LINE);
    }

    /// MPI-12: an injectable stream keeps the proxy's id in the shell, tells the window it is ready, and
    /// `chat.inject` posts a user turn to the proxy's fixed route.
    #[tokio::test]
    async fn inject_adds_a_user_turn_through_the_proxy_and_hides_its_id() {
        const SID: &str = "00112233445566778899aabbccddeeff";
        let (port, mut heads) = serve(|head| {
            if head.starts_with("POST /api/nexus/sessions/") {
                return crate::http::testserver::reply("202 Accepted", "application/json", "{\"mode\":\"native\",\"queued_tokens\":3}");
            }
            let mut parts = vec![b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec()];
            parts.push(format!("{{\"message\":{{\"content\":\"\"}},\"done\":false,\"nexus_session\":\"{SID}\",\"nexus_inject_mode\":\"native\"}}\n").into_bytes());
            for i in 0..60 {
                parts.push(format!("{{\"message\":{{\"content\":\"{i} \"}}}}\n").into_bytes());
            }
            // The real native stack reports applied injections only on the last line (found by the MPI-12
            // click-through: no `nexus_injected` line comes in native mode).
            parts.push(b"{\"done\":true,\"nexus_injections_applied\":[3]}\n".to_vec());
            parts
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        let r = chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "inject": true}));
        let sid = r["streamId"].as_str().unwrap().to_string();
        // Wait for the ready event.
        for _ in 0..200 {
            if seen.lock().unwrap().iter().any(|e| e["type"] == "inject-ready") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let ready = seen.lock().unwrap().iter().find(|e| e["type"] == "inject-ready").cloned().expect("ready");
        assert_eq!(ready["mode"], "native");
        let out = chats.inject(Some(&json!(sid)), Some(&json!("stop now")), None).await;
        assert_eq!(out, json!({"ok": true, "mode": "native", "when": "now"}));
        // Misuse is refused before anything is sent.
        assert_eq!(chats.inject(Some(&json!("nope")), Some(&json!("x")), None).await["ok"], false);
        assert_eq!(chats.inject(Some(&json!(sid)), Some(&json!(" ")), None).await["ok"], false);
        let big = "a".repeat(MAX_INJECT_BYTES + 1);
        assert_eq!(chats.inject(Some(&json!(sid)), Some(&json!(big)), None).await["ok"], false);
        let events = wait_done(&seen).await;
        assert_eq!(events.iter().filter(|e| e["type"] == "injected").count(), 1, "{events:?}");
        // SECURITY: the proxy's capability id never reaches the window (CWE-639).
        assert!(!events.iter().any(|e| e.to_string().contains(SID)));
        let start_head = heads.recv().await.unwrap();
        assert!(start_head.contains("\"nexus_inject\":true"));
        let inject_head = heads.recv().await.unwrap();
        assert!(inject_head.starts_with(&format!("POST /api/nexus/sessions/{SID}/inject")));
        assert!(inject_head.contains("\"as\":\"user_turn\"") && inject_head.contains("stop now"));
        // After the end the stream is gone.
        assert_eq!(chats.inject(Some(&json!(sid)), Some(&json!("x")), None).await["ok"], false);
        // A non-boolean flag is refused.
        assert!(validate_chat_request(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "inject": "yes"})).is_err());
    }

    /// MPX-5: `chat.inject` options are allow-listed and passed on; a `nexus_follow_up` line becomes a capped
    /// `follow-up` event and the last line's dropped count reaches the `done` event.
    #[tokio::test]
    async fn inject_options_follow_up_event_and_dropped_count() {
        const SID: &str = "0123456789abcdef0123456789abcdef";
        let (port, mut heads) = serve(|head| {
            if head.starts_with("POST /api/nexus/sessions/") {
                return crate::http::testserver::reply("202 Accepted", "application/json", "{\"mode\":\"native\",\"queued_tokens\":3}");
            }
            let mut parts = vec![b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec()];
            parts.push(format!("{{\"message\":{{\"content\":\"\"}},\"done\":false,\"nexus_session\":\"{SID}\",\"nexus_inject_mode\":\"native\"}}\n").into_bytes());
            for i in 0..40 {
                parts.push(format!("{{\"message\":{{\"content\":\"{i} \"}}}}\n").into_bytes());
            }
            // An untrusted, oversized position is capped; a normal one passes through.
            parts.push(b"{\"message\":{\"content\":\"\"},\"nexus_follow_up\":{\"tokens\":2,\"at_chars\":5}}\n".to_vec());
            parts.push(b"{\"message\":{\"content\":\"\"},\"nexus_follow_up\":{\"at_chars\":99999999999}}\n".to_vec());
            parts.push(b"{\"done\":true,\"nexus_follow_ups_applied\":[40],\"nexus_follow_ups_dropped\":99999}\n".to_vec());
            parts
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        let r = chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "inject": true}));
        let sid = r["streamId"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if seen.lock().unwrap().iter().any(|e| e["type"] == "inject-ready") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // SECURITY: unknown or mistyped options are refused before anything is sent (CWE-20).
        for bad in [
            json!({"as": "text"}),
            json!({"when": "later"}),
            json!({"as": 1}),
            json!({"when": ["now"]}),
            json!({"extendTokens": -1}),
            json!({"extendTokens": 8193}),
            json!({"extendTokens": "256"}),
        ] {
            assert_eq!(chats.inject(Some(&json!(sid)), Some(&json!("x")), Some(&bad)).await["ok"], false, "{bad}");
        }
        let out = chats
            .inject(Some(&json!(sid)), Some(&json!("then this")), Some(&json!({"as": "context", "when": "after_answer", "extendTokens": 256})))
            .await;
        assert_eq!(out, json!({"ok": true, "mode": "native", "when": "after_answer"}));
        let out_b = chats
            .inject(Some(&json!(sid)), Some(&json!("at sentence")), Some(&json!({"when": "boundary"})))
            .await;
        assert_eq!(out_b, json!({"ok": true, "mode": "native", "when": "boundary"}));
        let events = wait_done(&seen).await;
        let follow: Vec<_> = events.iter().filter(|e| e["type"] == "follow-up").collect();
        assert_eq!(follow.len(), 2, "{events:?}");
        assert_eq!(follow[0]["atChars"], 5);
        assert_eq!(follow[1]["atChars"], MAX_ROLLBACK_KEEP_CHARS);
        let done = events.iter().find(|e| e["type"] == "done").unwrap();
        assert_eq!(done["followUpsDropped"], MAX_ANNOUNCED_INJECTIONS as u64);
        let _start = heads.recv().await.unwrap();
        let inject_head = heads.recv().await.unwrap();
        assert!(
            inject_head.contains("\"as\":\"context\"")
                && inject_head.contains("\"when\":\"after_answer\"")
                && inject_head.contains("\"extend_tokens\":256"),
            "{inject_head}"
        );
        let boundary_head = heads.recv().await.unwrap();
        assert!(boundary_head.contains("\"when\":\"boundary\""), "{boundary_head}");
        // Only the two accepted requests reached the proxy.
        assert!(heads.try_recv().is_err());
    }

    /// RCR-6 follow-up: `chat.undo` posts to the proxy's undo route with the shell-held id, allow-lists the outcome,
    /// and a `nexus_rollback` line becomes a capped `rollback` event for the window.
    #[tokio::test]
    async fn undo_goes_through_the_proxy_and_rollback_reaches_the_window() {
        const SID: &str = "ffeeddccbbaa99887766554433221100";
        let (port, mut heads) = serve(|head| {
            if head.starts_with("POST /api/nexus/sessions/") && head.contains("/undo") {
                return crate::http::testserver::reply("202 Accepted", "application/json", "{\"undo\":\"scheduled\",\"mode\":\"native\"}");
            }
            let mut parts = vec![b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec()];
            parts.push(format!("{{\"message\":{{\"content\":\"\"}},\"done\":false,\"nexus_session\":\"{SID}\",\"nexus_inject_mode\":\"native\"}}\n").into_bytes());
            for i in 0..60 {
                parts.push(format!("{{\"message\":{{\"content\":\"{i} \"}}}}\n").into_bytes());
            }
            parts.push(b"{\"message\":{\"content\":\"\"},\"nexus_rollback\":{\"tokens\":3,\"keep_bytes\":6,\"keep_chars\":6}}\n".to_vec());
            parts.push(b"{\"message\":{\"content\":\"x\"},\"nexus_rollback\":{\"keep_chars\":99999999999}}\n".to_vec());
            parts.push(b"{\"message\":{\"content\":\"\"},\"nexus_rollback\":{\"keep_chars\":-1}}\n".to_vec());
            parts.push(b"{\"done\":true,\"nexus_injections_undone\":1}\n".to_vec());
            parts
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        let r = chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "inject": true}));
        let sid = r["streamId"].as_str().unwrap().to_string();
        for _ in 0..200 {
            if seen.lock().unwrap().iter().any(|e| e["type"] == "inject-ready") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(chats.undo(Some(&json!(sid))).await, json!({"ok": true, "undo": "scheduled"}));
        assert_eq!(chats.undo(Some(&json!("nope"))).await["ok"], false);
        let events = wait_done(&seen).await;
        let rollbacks: Vec<&Value> = events.iter().filter(|e| e["type"] == "rollback").collect();
        // A negative count is ignored; a huge one is capped.
        assert_eq!(rollbacks.len(), 2, "{events:?}");
        assert_eq!(rollbacks[0]["keepChars"], 6);
        assert_eq!(rollbacks[1]["keepChars"], MAX_ROLLBACK_KEEP_CHARS);
        assert!(!events.iter().any(|e| e.to_string().contains(SID)));
        let _start = heads.recv().await.unwrap();
        let undo_head = heads.recv().await.unwrap();
        assert!(undo_head.starts_with(&format!("POST /api/nexus/sessions/{SID}/undo")), "{undo_head}");
        // The stream ended: nothing left to undo.
        assert_eq!(chats.undo(Some(&json!(sid))).await["ok"], false);
    }

    /// MPI-12: restart mode announces each injection with a line and lists it again at the end; the window hears
    /// of it once. A flood of applied positions is capped (CWE-400).
    #[tokio::test]
    async fn injections_are_announced_once_and_capped() {
        const SID: &str = "00112233445566778899aabbccddeeff";
        let (port, _heads) = serve(|_| {
            let mut parts = vec![b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec()];
            parts.push(format!("{{\"message\":{{\"content\":\"\"}},\"done\":false,\"nexus_session\":\"{SID}\",\"nexus_inject_mode\":\"restart\"}}\n").into_bytes());
            parts.push(b"{\"message\":{\"content\":\"a\"},\"nexus_injected\":{\"mode\":\"restart\"}}\n".to_vec());
            parts.push(b"{\"done\":true,\"nexus_injections_applied\":[1]}\n".to_vec());
            parts
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "inject": true}));
        let events = wait_done(&seen).await;
        assert_eq!(events.iter().filter(|e| e["type"] == "injected").count(), 1, "{events:?}");

        let many = format!("{{\"done\":true,\"nexus_injections_applied\":[{}]}}\n", vec!["1"; 1000].join(","));
        let (port, _heads) = serve(move |_| {
            let mut parts = vec![b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n".to_vec()];
            parts.push(many.clone().into_bytes());
            parts
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
        chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "inject": true}));
        let events = wait_done(&seen).await;
        assert_eq!(events.iter().filter(|e| e["type"] == "injected").count(), MAX_ANNOUNCED_INJECTIONS);
    }

    /// SHP-15: a used-up plan reaches the window typed, before the stream and inside it; other errors stay errors.
    #[tokio::test]
    async fn a_usage_limit_is_typed() {
        for (status, kind, body, code) in [
            ("429 Too Many Requests", "application/json", r#"{"error":{"code":"insufficient_quota","message":"m"}}"#, "insufficient_quota"),
            ("200 OK", "application/x-ndjson", "{\"error\":{\"code\":\"billing_error\",\"message\":\"m\"}}\n", "billing_error"),
            ("429 Too Many Requests", "application/json", r#"{"error":"usage limit"}"#, ""),
        ] {
            let (port, _) = serve(move |_| crate::http::testserver::reply(status, kind, body)).await;
            let (emit, seen) = collector();
            let chats = ChatStreams::new(Arc::new(move || port), emit, ChatLimits::default());
            chats.start(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}));
            let events = wait_done(&seen).await;
            let last = events.last().unwrap();
            assert_eq!(last["type"], "error");
            assert_eq!(last["limit"]["code"].as_str().unwrap_or(""), code);
        }
    }

    #[tokio::test]
    async fn reports_proxy_errors_and_limits() {
        let (port, _) = serve(|_| {
            crate::http::testserver::reply(
                "500 Internal Server Error",
                "application/json",
                "{\"error\":\"model token=abcdef missing\"}",
            )
        })
        .await;
        let (emit, seen) = collector();
        let chats = ChatStreams::new(
            Arc::new(move || port),
            emit,
            ChatLimits {
                max_streams: 1,
                ..ChatLimits::default()
            },
        );
        let req = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
        assert_eq!(chats.start(&req)["ok"], true);
        assert_eq!(
            chats.start(&req)["error"],
            "At most 1 replies can stream at once. Wait for one to finish."
        );
        let events = wait_done(&seen).await;
        assert_eq!(
            events.last().unwrap()["error"],
            "model token=[REDACTED] missing"
        );
        assert_eq!(
            chats.cancel(Some(&json!("../x"))).unwrap_err().message,
            "Unknown stream."
        );
        assert!(chats
            .cancel(Some(&json!("stream_0123456789abcdef")))
            .is_ok());
    }
}
