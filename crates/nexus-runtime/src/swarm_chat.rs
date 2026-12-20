// =============================================================================
// File: crates/nexus-runtime/src/swarm_chat.rs
// Purpose: SWM-11 OpenAI-style chat route on peer-split runs: `POST /v1/nexus/swarm/chat/completions` takes an
//          OpenAI Chat Completions body (messages, max_tokens, temperature, top_p, seed, stop, stream) plus an
//          optional `nexus_swarm` object (stages, local_layers, gate, top_k) and runs it with the model's layers
//          split between this node and peer stages (`swarm_node::stage_generate_checked`). It answers a
//          `chat.completion` object, or `chat.completion.chunk` server-sent events when `stream` is true, so
//          existing OpenAI clients can use a swarm split without changes.
// Inputs:  JSON body from the owner's app or a local client holding the management token (route prefix
//          `/v1/nexus/swarm/` is management, `server::MANAGEMENT_PREFIXES`).
// Outputs: JSON or SSE; no peer addresses; error texts are fixed (CWE-209).
// Security controls: allow-listed fields and bounds before any work (CWE-20, CWE-400): at most 4 stop strings of
//          1..=64 bytes, `n` must be 1, tools / functions / response formats / logprobs refused rather than ignored
//          (a client must not believe a feature ran when it did not); everything else is checked by
//          `swarm_node::parse_stage_generate` (plain `.gguf` name, CWE-22; messages, tokens, stages, gate). One
//          staged run at a time (CWE-770). Prompt residuals reach the stage peers as on the generate route (owner
//          decision SWM-D7; peers' own scopes apply).
// Dependencies: axum (SSE), serde_json, tokio (workspace), getrandom (completion ids).
// =============================================================================

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::media_stream_gate::Step;
use crate::server::RuntimeAppState;
use crate::swarm_node::{StageGenerateRequest, TokenSink};

/// Most stop strings per request (as OpenAI).
pub const MAX_STOPS: usize = 4;
/// Longest stop string in bytes.
pub const MAX_STOP_BYTES: usize = 64;

/// Body fields this route reads; any other top-level field is refused (`unsupported`) unless it is a known
/// OpenAI field with no effect on a single, non-tool answer.
const KNOWN: &[&str] = &[
    "model",
    "messages",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "seed",
    "stop",
    "stream",
    "n",
    "nexus_swarm",
    // Accepted and ignored: they do not change what a single text answer is.
    "user",
    "stream_options",
    "presence_penalty",
    "frequency_penalty",
    "store",
    "metadata",
];

/// Fields that would change the answer's meaning; refused so a client never assumes they ran.
const REFUSED: &[&str] = &[
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "response_format",
    "logprobs",
    "top_logprobs",
    "logit_bias",
    "audio",
    "modalities",
    "prediction",
];

/// A parsed chat request: the staged-generation request, stop strings and whether to stream.
#[derive(Debug)]
pub struct ChatRequest {
    pub gen: StageGenerateRequest,
    pub stops: Vec<String>,
    pub stream: bool,
}

/// Turn an OpenAI Chat Completions body into a staged-generation request.
///
/// # Errors
/// A fixed message for a refused feature, an unknown field, or a value out of range.
///
/// # Security
/// Allow-list of fields (CWE-20); bounded stops (CWE-400); the rest is checked by `parse_stage_generate`.
pub fn parse_chat(body: &Value) -> Result<ChatRequest, String> {
    let o = body.as_object().ok_or("the body must be a JSON object")?;
    for k in o.keys() {
        if REFUSED.contains(&k.as_str()) {
            return Err(format!("{k} is not supported on swarm runs"));
        }
        if !KNOWN.contains(&k.as_str()) {
            return Err("unknown field in the body".into());
        }
    }
    if o.get("n").is_some_and(|n| n.as_u64() != Some(1)) {
        return Err("n must be 1".into());
    }
    let mut gen = serde_json::Map::new();
    for k in ["model", "messages", "temperature", "top_p", "seed"] {
        if let Some(v) = o.get(k) {
            if !v.is_null() {
                gen.insert(k.into(), v.clone());
            }
        }
    }
    if o.get("messages").is_none() {
        return Err("messages is required".into());
    }
    let max = o
        .get("max_completion_tokens")
        .or_else(|| o.get("max_tokens"))
        .filter(|v| !v.is_null());
    if let Some(m) = max {
        gen.insert("max_tokens".into(), m.clone());
    }
    if let Some(ns) = o.get("nexus_swarm") {
        let ns = ns.as_object().ok_or("nexus_swarm must be an object")?;
        for (k, v) in ns {
            // SECURITY: only these keys pass through (CWE-20).
            if !matches!(k.as_str(), "stages" | "local_layers" | "gate" | "top_k") {
                return Err("unknown field in nexus_swarm".into());
            }
            gen.insert(k.clone(), v.clone());
        }
    }
    let gen: StageGenerateRequest = serde_json::from_value(Value::Object(gen))
        .map_err(|_| "a field has the wrong type".to_string())?;
    crate::swarm_node::parse_stage_generate(&gen)?;
    let stops: Vec<String> = match o.get("stop") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or("stop entries must be strings")
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("stop must be a string or a list of strings".into()),
    };
    // SECURITY: bounded stop list (CWE-400).
    if stops.len() > MAX_STOPS
        || stops
            .iter()
            .any(|s| s.is_empty() || s.len() > MAX_STOP_BYTES)
    {
        return Err(format!(
            "stop takes at most {MAX_STOPS} strings of 1 to {MAX_STOP_BYTES} bytes"
        ));
    }
    let stream = match o.get("stream") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("stream must be true or false".into()),
    };
    Ok(ChatRequest { gen, stops, stream })
}

/// Incremental text with stop sequences: given the whole decoded answer after each token, says what new text may
/// be shown and whether a stop string was reached. Text that could still be the start of a stop string, or an
/// unfinished UTF-8 character (U+FFFD at the end), is held back until it is decided.
#[derive(Debug, Default)]
pub struct TextStream {
    stops: Vec<String>,
    shown: String,
    stopped: bool,
}

impl TextStream {
    /// A stream that ends at the first of `stops`.
    pub fn new(stops: Vec<String>) -> Self {
        Self {
            stops,
            shown: String::new(),
            stopped: false,
        }
    }

    /// Whether a stop string was reached.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// The text shown so far.
    pub fn shown(&self) -> &str {
        &self.shown
    }

    /// Take the whole answer so far; return the new text to show (possibly empty).
    pub fn push(&mut self, full: &str) -> String {
        if self.stopped {
            return String::new();
        }
        if let Some(cut) = self
            .stops
            .iter()
            .filter_map(|s| full.find(s.as_str()))
            .min()
        {
            self.stopped = true;
            return self.advance(full, cut);
        }
        let hold = self
            .stops
            .iter()
            .map(|s| s.len().saturating_sub(1))
            .max()
            .unwrap_or(0);
        let mut safe = full.trim_end_matches('\u{FFFD}').len().saturating_sub(hold);
        while safe > 0 && !full.is_char_boundary(safe) {
            safe -= 1;
        }
        self.advance(full, safe)
    }

    /// The answer is complete: return the rest of the text (up to a stop string, if one was reached).
    pub fn finish(&mut self, full: &str) -> String {
        if self.stopped {
            return String::new();
        }
        let end = self
            .stops
            .iter()
            .filter_map(|s| full.find(s.as_str()))
            .min()
            .unwrap_or(full.len());
        self.stopped = end < full.len();
        self.advance(full, end)
    }

    fn advance(&mut self, full: &str, to: usize) -> String {
        // A decoder may re-spell earlier text (rare); new text is only what extends what was shown.
        if to <= self.shown.len() || !full.starts_with(self.shown.as_str()) {
            return String::new();
        }
        let delta = full[self.shown.len()..to].to_string();
        self.shown.push_str(&delta);
        delta
    }
}

fn completion_id() -> String {
    let mut b = [0u8; 12];
    // SECURITY: CSPRNG id, no counter that reveals load (CWE-330).
    let _ = getrandom::getrandom(&mut b);
    format!("chatcmpl-swarm-{}", hex::encode(b))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (
        code,
        Json(json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

/// `POST /v1/nexus/swarm/chat/completions` (management token): OpenAI-style chat on a peer-split run (`SWM-11`).
///
/// # Security
/// See the file header: allow-listed body, fixed error texts, one run at a time, management route (CWE-306).
pub async fn handle_chat(
    State(state): State<Arc<RuntimeAppState>>,
    Json(body): Json<Value>,
) -> Response {
    let req = match parse_chat(&body) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    };
    let model = req.gen.model.clone();
    let id = completion_id();
    let created = now_secs();
    if !req.stream {
        let mut ts = TextStream::new(req.stops.clone());
        let sink: TokenSink = Box::new(move |tk, out| {
            ts.push(&tk.decode(out, true));
            !ts.stopped()
        });
        let v = match crate::swarm_node::stage_generate_checked(&state, req.gen, false, Some(sink))
            .await
        {
            Ok(v) => v,
            Err((code, e)) => return err(code, &e),
        };
        let mut ts = TextStream::new(req.stops);
        let text = v["text"].as_str().unwrap_or_default();
        ts.finish(text);
        let completion = v["token_ids"].as_array().map_or(0, Vec::len);
        let prompt = v["prompt_tokens"].as_u64().unwrap_or(0);
        let finish = if ts.stopped() {
            "stop"
        } else {
            v["finish_reason"].as_str().unwrap_or("stop")
        };
        return Json(json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": ts.shown()}, "finish_reason": finish}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion as u64},
            "nexus_swarm": {"plan": v["plan"], "failovers": v["failovers"], "migrations": v["migrations"], "seconds": v["seconds"]},
        }))
        .into_response();
    }
    // Streaming: deltas go out as they are decided; the run itself is the same call as above.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let chunk = {
        let (id, model) = (id.clone(), model.clone());
        move |delta: Value, finish: Value| {
            json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}).to_string()
        }
    };
    let _ = tx.send(chunk(
        json!({"role": "assistant", "content": ""}),
        Value::Null,
    ));
    // One text stream shared by the per-token sink and the final step, so nothing is sent twice.
    let ts = Arc::new(std::sync::Mutex::new(TextStream::new(req.stops.clone())));
    // SWM-18 / W5-F6: SECURITY: streamed text goes out only after the content gate checked it in windows (locked
    // child-safety rule, fail closed); a block ends the run with `content_filter` and nothing more is sent.
    let sg = Arc::new(std::sync::Mutex::new(
        crate::media_stream_gate::StreamGate::new(&state, "swarm-chat-stream").await,
    ));
    let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (tx2, chunk2, ts2, sg2, blocked2) = (
        tx.clone(),
        chunk.clone(),
        Arc::clone(&ts),
        Arc::clone(&sg),
        Arc::clone(&blocked),
    );
    let sink: TokenSink = Box::new(move |tk, out| {
        let mut t = ts2.lock().unwrap_or_else(|p| p.into_inner());
        let d = t.push(&tk.decode(out, true));
        if !d.is_empty() {
            match sg2.lock().unwrap_or_else(|p| p.into_inner()).push(&d) {
                Step::Release(r) if !r.is_empty() => {
                    let _ = tx2.send(chunk2(json!({"content": r}), Value::Null));
                }
                Step::Release(_) => {}
                Step::Block(_) => {
                    blocked2.store(true, std::sync::atomic::Ordering::SeqCst);
                    return false;
                }
            }
        }
        // A client that went away ends the run (CWE-400).
        !t.stopped() && !tx2.is_closed()
    });
    tokio::spawn(async move {
        match crate::swarm_node::stage_generate_checked(&state, req.gen, false, Some(sink)).await {
            Ok(_) if blocked.load(std::sync::atomic::Ordering::SeqCst) => {
                let _ = tx.send(chunk(json!({}), json!("content_filter")));
            }
            Ok(v) => {
                // The text held back for stop matching is decided now, from the final answer.
                let (rest, stopped) = {
                    let mut t = ts.lock().unwrap_or_else(|p| p.into_inner());
                    let rest = t.finish(v["text"].as_str().unwrap_or_default());
                    (rest, t.stopped())
                };
                // Then the stream gate's final check over everything, and its held-back text.
                let mut g = sg.lock().unwrap_or_else(|p| p.into_inner());
                if !rest.is_empty() {
                    let _ = g.push(&rest);
                }
                match g.finish() {
                    Step::Release(r) => {
                        if !r.is_empty() {
                            let _ = tx.send(chunk(json!({"content": r}), Value::Null));
                        }
                        let finish = if stopped {
                            "stop"
                        } else {
                            v["finish_reason"].as_str().unwrap_or("stop")
                        };
                        let _ = tx.send(chunk(json!({}), json!(finish)));
                    }
                    Step::Block(_) => {
                        let _ = tx.send(chunk(json!({}), json!("content_filter")));
                    }
                }
            }
            Err((StatusCode::FORBIDDEN, _)) => {
                let _ = tx.send(chunk(json!({}), json!("content_filter")));
            }
            Err((_, e)) => {
                let _ =
                    tx.send(json!({"error": {"message": e, "type": "swarm_error"}}).to_string());
            }
        }
        let _ = tx.send("[DONE]".into());
    });
    let events = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|d| (Ok::<Event, Infallible>(Event::default().data(d)), rx))
    });
    Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(extra: Value) -> Value {
        let mut b = json!({"model": "m.gguf", "messages": [{"role": "user", "content": "hi"}]});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    }

    #[test]
    fn openai_bodies_map_onto_staged_runs() {
        let r = parse_chat(&body(json!({"max_tokens": 12, "temperature": 0.7, "top_p": 0.9, "seed": 3, "stop": ["\n\n", "END"], "stream": true, "n": 1, "user": "x",
            "nexus_swarm": {"stages": 2, "local_layers": 0, "gate": "sffn=0.75", "top_k": 20}})))
        .unwrap();
        assert!(r.stream);
        assert_eq!(r.stops, vec!["\n\n".to_string(), "END".into()]);
        assert_eq!(
            (
                r.gen.max_tokens,
                r.gen.stages,
                r.gen.local_layers,
                r.gen.top_k,
                r.gen.seed
            ),
            (12, 2, Some(0), Some(20), Some(3))
        );
        assert_eq!(r.gen.gate.as_deref(), Some("sffn=0.75"));
        // max_completion_tokens wins over max_tokens; a single stop string is a list of one.
        let r = parse_chat(&body(
            json!({"max_tokens": 12, "max_completion_tokens": 5, "stop": "x"}),
        ))
        .unwrap();
        assert_eq!((r.gen.max_tokens, r.stops.len(), r.stream), (5, 1, false));
    }

    #[test]
    fn features_that_would_not_run_are_refused() {
        for bad in [
            json!({"tools": []}),
            json!({"response_format": {"type": "json_object"}}),
            json!({"logprobs": true}),
            json!({"n": 2}),
            json!({"surprise": 1}),
            json!({"stop": ["a", "b", "c", "d", "e"]}),
            json!({"stop": [""]}),
            json!({"stop": ["x".repeat(65)]}),
            json!({"stop": 5}),
            json!({"stream": "yes"}),
            json!({"nexus_swarm": {"peers": "all"}}),
            json!({"nexus_swarm": {"stages": 9}}),
            json!({"model": "../m.gguf"}),
            json!({"max_tokens": 100000}),
            json!({"temperature": 5}),
        ] {
            assert!(parse_chat(&body(bad.clone())).is_err(), "{bad}");
        }
        assert!(
            parse_chat(&json!({"model": "m.gguf"})).is_err(),
            "messages are required"
        );
        assert!(parse_chat(&json!([1])).is_err());
    }

    #[test]
    fn text_streams_hold_back_possible_stops_and_cut_at_the_first() {
        let mut t = TextStream::new(vec!["END".into()]);
        let mut out = String::new();
        for full in [
            "Hel",
            "Hello E",
            "Hello EN",
            "Hello ENX",
            "Hello ENX wE",
            "Hello ENX wEND more",
        ] {
            out.push_str(&t.push(full));
            // Never shows text that could still turn into the stop string.
            assert!(!out.contains("END"));
        }
        assert!(t.stopped());
        assert_eq!(out, "Hello ENX w");
        assert_eq!(t.finish("Hello ENX wEND more"), "");
        // No stop strings: everything but an unfinished character goes out at once; finish sends the rest.
        let mut t = TextStream::new(Vec::new());
        assert_eq!(t.push("ab\u{FFFD}"), "ab");
        assert_eq!(t.push("abé"), "é");
        assert_eq!(t.finish("abéc"), "c");
        assert!(!t.stopped());
        // finish alone cuts at a stop string too.
        let mut t = TextStream::new(vec!["\n".into()]);
        assert_eq!(t.finish("one\ntwo"), "one");
        assert!(t.stopped());
    }
}
