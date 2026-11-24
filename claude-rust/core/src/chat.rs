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
        messages.push(json!({ "role": role, "content": content }));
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
    }
    let mut body = json!({ "model": model, "messages": messages, "stream": true });
    if !options.is_empty() {
        body["options"] = Value::Object(options);
    }
    encode_body(&body, MAX_CHAT_REQUEST_BYTES)?;
    Ok(body)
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
            return self.finish(id, slot, error(reply_error(&reply).message), false);
        }
        let headers =
            filter_nexus_headers(res.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        (self.emit)(json!({ "streamId": id, "type": "meta", "headers": headers }));
        let mut decoder = NdjsonDecoder::new();
        let mut utf8 = Utf8Carry::default();
        let mut total = 0usize;
        let mut saw_done = false;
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
                self.finish(
                    id,
                    slot,
                    error(if text.is_empty() {
                        "The model stopped with an error.".into()
                    } else {
                        text
                    }),
                    false,
                );
                return false;
            }
            let text = chunk_text(&obj);
            if !text.is_empty() {
                (self.emit)(json!({ "streamId": id, "type": "delta", "content": text }));
            }
            if obj.get("done") == Some(&Value::Bool(true)) {
                *saw_done = true;
                self.finish(id, slot, json!({ "streamId": id, "type": "done", "stats": stats_value(&chunk_stats(&obj)) }), false);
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
        assert_eq!(chats.open(), 0);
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
