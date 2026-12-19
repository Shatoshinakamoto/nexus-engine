//! File: crates/nexus-router9/src/responses.rs
//!
//! Purpose: `NTI-28` OpenAI Responses API surface (`POST /v1/responses`) for clients that speak only it, first of
//! all the Codex CLI (0.177 sends `wire_api = "responses"` with streaming, `developer` messages, flat `function`
//! tools, `namespace` tools and `web_search`). FreeLLMAPI serves the same surface; 9router and the NEXUS port did
//! not, so Codex could not use NEXUS at all (client matrix, docs/research/nti-items/12-client-matrix.md).
//! The request is translated to the router's internal OpenAI-chat shape and runs through the same dispatcher
//! (combos, fallback, cooldown, context sizing); the answer events are encoded back as Responses SSE events
//! (`response.created` ... `response.completed`) or one Responses object.
//! Inputs: an untrusted Responses request body. Outputs: an internal chat body; SSE text / JSON for the client.
//! Security: input item count, text length and tool count are capped before translation (CWE-400); unknown item and
//! tool types are dropped (never executed or forwarded raw, CWE-20); `namespace` and hosted tools (`web_search`)
//! are left out because the router cannot run them; every SSE frame is serialised JSON (no raw client text is
//! written into SSE field names, CWE-93); ids come from the OS CSPRNG (CWE-330).
//! Dependencies: serde_json (workspace); translate::{Ev, Collected, rand_id}.

use crate::translate::{rand_id, Collected, Ev};
use serde_json::{json, Map, Value};

/// Most input items translated from one request.
pub const MAX_ITEMS: usize = 4096;
/// Most function tools forwarded.
pub const MAX_TOOLS: usize = 256;
/// Longest text taken from one input item, bytes.
pub const MAX_ITEM_TEXT: usize = 4 * 1024 * 1024;

fn capped(s: &str) -> String {
    if s.len() <= MAX_ITEM_TEXT {
        return s.to_string();
    }
    let mut end = MAX_ITEM_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Text of a Responses `content` value: a string, or an array of parts with `text` (input_text, output_text, text).
fn content_text(v: &Value) -> String {
    match v {
        Value::String(s) => capped(s),
        Value::Array(parts) => capped(
            &parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        _ => String::new(),
    }
}

/// Translates a Responses request into the router's internal OpenAI-chat body. Returns the body and the names of
/// tools that were left out (for the status line).
pub fn responses_to_internal(raw: &Value) -> Result<(Value, Vec<String>), String> {
    let mut msgs: Vec<Value> = Vec::new();
    let mut system = String::new();
    if let Some(i) = raw.get("instructions").and_then(Value::as_str) {
        system.push_str(&capped(i));
    }
    let push_system = |system: &mut String, t: &str| {
        if !system.is_empty() {
            system.push_str("\n\n");
        }
        system.push_str(t);
    };
    match raw.get("input") {
        Some(Value::String(s)) => msgs.push(json!({"role":"user","content":capped(s)})),
        Some(Value::Array(items)) => {
            if items.len() > MAX_ITEMS {
                return Err(format!("too many input items (most {MAX_ITEMS})"));
            }
            for it in items {
                let kind = it.get("type").and_then(Value::as_str).unwrap_or("message");
                match kind {
                    "message" => {
                        let text = content_text(it.get("content").unwrap_or(&Value::Null));
                        match it.get("role").and_then(Value::as_str).unwrap_or("user") {
                            // Leading developer/system text goes into the one system message (chat templates of
                            // small local models expect a single system turn at the start).
                            "developer" | "system" if msgs.is_empty() => {
                                push_system(&mut system, &text)
                            }
                            "developer" | "system" => msgs.push(
                                json!({"role":"user","content":format!("[instructions]\n{text}")}),
                            ),
                            "assistant" => msgs.push(json!({"role":"assistant","content":text})),
                            _ => msgs.push(json!({"role":"user","content":text})),
                        }
                    }
                    "function_call" | "custom_tool_call" => {
                        let call_id = it
                            .get("call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("call_0");
                        let name = it.get("name").and_then(Value::as_str).unwrap_or("tool");
                        let args = match (it.get("arguments"), it.get("input")) {
                            (Some(Value::String(a)), _) => capped(a),
                            (_, Some(Value::String(i))) => json!({"input": capped(i)}).to_string(),
                            _ => "{}".into(),
                        };
                        let call = json!({"id":call_id,"type":"function","function":{"name":name,"arguments":args}});
                        // Consecutive calls belong to one assistant turn.
                        match msgs.last_mut() {
                            Some(m)
                                if m["role"] == "assistant" && m.get("tool_calls").is_some() =>
                            {
                                if let Some(a) = m["tool_calls"].as_array_mut() {
                                    a.push(call);
                                }
                            }
                            Some(m)
                                if m["role"] == "assistant" && m.get("tool_calls").is_none() =>
                            {
                                m["tool_calls"] = json!([call]);
                            }
                            _ => msgs
                                .push(json!({"role":"assistant","content":"","tool_calls":[call]})),
                        }
                    }
                    "function_call_output" | "custom_tool_call_output" => {
                        let call_id = it
                            .get("call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("call_0");
                        let out = content_text(it.get("output").unwrap_or(&Value::Null));
                        msgs.push(json!({"role":"tool","tool_call_id":call_id,"content":out}));
                    }
                    // reasoning items (encrypted or summaries), images and anything new: not forwarded.
                    _ => {}
                }
            }
        }
        _ => return Err("request needs input (a string or an array of items)".into()),
    }
    if !system.is_empty() {
        msgs.insert(0, json!({"role":"system","content":system}));
    }
    let mut dropped = Vec::new();
    let mut tools = Vec::new();
    if let Some(ts) = raw.get("tools").and_then(Value::as_array) {
        for t in ts {
            match (
                t.get("type").and_then(Value::as_str),
                t.get("name").and_then(Value::as_str),
            ) {
                (Some("function"), Some(name)) if tools.len() < MAX_TOOLS => {
                    tools.push(json!({"type":"function","function":{
                        "name": name,
                        "description": t.get("description").cloned().unwrap_or(Value::String(String::new())),
                        "parameters": t.get("parameters").cloned().unwrap_or(json!({"type":"object","properties":{}}))
                    }}))
                }
                (kind, name) => dropped.push(format!("{}:{}", kind.unwrap_or("?"), name.unwrap_or("-"))),
            }
        }
    }
    let mut body = Map::new();
    body.insert(
        "model".into(),
        raw.get("model").cloned().unwrap_or(Value::Null),
    );
    body.insert("messages".into(), Value::Array(msgs));
    body.insert(
        "stream".into(),
        Value::Bool(raw.get("stream").and_then(Value::as_bool).unwrap_or(false)),
    );
    if !tools.is_empty() {
        body.insert("tools".into(), Value::Array(tools));
        if let Some(tc) = raw.get("tool_choice").filter(|v| v.is_string()) {
            body.insert("tool_choice".into(), tc.clone());
        }
    }
    if let Some(n) = raw.get("max_output_tokens").and_then(Value::as_u64) {
        body.insert("max_tokens".into(), json!(n));
    }
    for k in ["temperature", "top_p"] {
        if let Some(v) = raw.get(k).filter(|v| v.is_number()) {
            body.insert(k.into(), v.clone());
        }
    }
    Ok((Value::Object(body), dropped))
}

/// Encodes router events as Responses SSE events for one client response.
pub struct ResponsesEncoder {
    id: String,
    model: String,
    created: u64,
    seq: u64,
    started: bool,
    /// Finished output items, in order.
    output: Vec<Value>,
    /// Open text message: (item id, output index, text so far).
    text: Option<(String, usize, String)>,
    /// Open function calls by router tool index: (item id, output index, call id, name, arguments so far).
    calls: Vec<(usize, String, usize, String, String, String)>,
    next_index: usize,
    pub finished: bool,
}

impl ResponsesEncoder {
    pub fn new(model: &str) -> Self {
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        ResponsesEncoder {
            id: rand_id("resp_"),
            model: model.to_string(),
            created,
            seq: 0,
            started: false,
            output: Vec::new(),
            text: None,
            calls: Vec::new(),
            next_index: 0,
            finished: false,
        }
    }

    fn ev(&mut self, kind: &str, mut data: Value) -> String {
        data["type"] = json!(kind);
        data["sequence_number"] = json!(self.seq);
        self.seq += 1;
        format!("event: {kind}\ndata: {data}\n\n")
    }

    fn response(&self, status: &str) -> Value {
        json!({"id":self.id,"object":"response","created_at":self.created,"status":status,"model":self.model,
               "output":self.output,"parallel_tool_calls":true,"tool_choice":"auto","tools":[]})
    }

    /// Opening frames, sent at once so the client sees a live response while the model loads.
    pub fn start(&mut self) -> String {
        if self.started {
            return String::new();
        }
        self.started = true;
        let r = self.response("in_progress");
        let mut s = self.ev("response.created", json!({"response": r.clone()}));
        s.push_str(&self.ev("response.in_progress", json!({"response": r})));
        s
    }

    fn close_text(&mut self) -> String {
        let Some((id, idx, text)) = self.text.take() else {
            return String::new();
        };
        let part = json!({"type":"output_text","text":text,"annotations":[]});
        let item = json!({"id":id,"type":"message","status":"completed","role":"assistant","content":[part.clone()]});
        let mut s = self.ev(
            "response.output_text.done",
            json!({"item_id":id,"output_index":idx,"content_index":0,"text":text}),
        );
        s.push_str(&self.ev(
            "response.content_part.done",
            json!({"item_id":id,"output_index":idx,"content_index":0,"part":part}),
        ));
        s.push_str(&self.ev(
            "response.output_item.done",
            json!({"output_index":idx,"item":item.clone()}),
        ));
        self.output.push(item);
        s
    }

    fn close_calls(&mut self) -> String {
        let mut s = String::new();
        for (_, id, idx, call_id, name, args) in std::mem::take(&mut self.calls) {
            let args = if args.trim().is_empty() {
                "{}".to_string()
            } else {
                args
            };
            let item = json!({"id":id,"type":"function_call","status":"completed","call_id":call_id,"name":name,"arguments":args});
            s.push_str(&self.ev(
                "response.function_call_arguments.done",
                json!({"item_id":id,"output_index":idx,"arguments":args}),
            ));
            s.push_str(&self.ev(
                "response.output_item.done",
                json!({"output_index":idx,"item":item.clone()}),
            ));
            self.output.push(item);
        }
        s
    }

    /// A keep-alive the client ignores (SSE comment). SECURITY: single line, capped (CWE-93).
    pub fn heartbeat(&self, status: &str) -> String {
        let s: String = status
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        format!(": nexus-router9 {s}\n\n")
    }

    /// Encodes one router event.
    pub fn encode(&mut self, ev: &Ev) -> String {
        let mut s = self.start();
        match ev {
            Ev::Status(st) => s.push_str(&self.heartbeat(st)),
            // Reasoning from a local model is not forwarded: Codex expects encrypted reasoning items it can send back.
            Ev::Reasoning(_) => {}
            Ev::Text(t) => {
                if self.text.is_none() {
                    let id = rand_id("msg_");
                    let idx = self.next_index;
                    self.next_index += 1;
                    s.push_str(&self.ev(
                        "response.output_item.added",
                        json!({"output_index":idx,
                        "item":{"id":id,"type":"message","status":"in_progress","role":"assistant","content":[]}}),
                    ));
                    s.push_str(&self.ev(
                        "response.content_part.added",
                        json!({"item_id":id,"output_index":idx,"content_index":0,
                        "part":{"type":"output_text","text":"","annotations":[]}}),
                    ));
                    self.text = Some((id, idx, String::new()));
                }
                if let Some((id, idx, buf)) = self.text.as_mut() {
                    buf.push_str(t);
                    let (id, idx) = (id.clone(), *idx);
                    s.push_str(&self.ev(
                        "response.output_text.delta",
                        json!({"item_id":id,"output_index":idx,"content_index":0,"delta":t}),
                    ));
                }
            }
            Ev::ToolStart { index, id, name } => {
                s.push_str(&self.close_text());
                let item_id = rand_id("fc_");
                let idx = self.next_index;
                self.next_index += 1;
                let call_id = if id.is_empty() {
                    rand_id("call_")
                } else {
                    id.clone()
                };
                s.push_str(&self.ev("response.output_item.added", json!({"output_index":idx,
                    "item":{"id":item_id,"type":"function_call","status":"in_progress","call_id":call_id,"name":name,"arguments":""}})));
                self.calls
                    .push((*index, item_id, idx, call_id, name.clone(), String::new()));
            }
            Ev::ToolArgs { index, delta } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.0 == *index) {
                    c.5.push_str(delta);
                    let (id, idx) = (c.1.clone(), c.2);
                    s.push_str(&self.ev(
                        "response.function_call_arguments.delta",
                        json!({"item_id":id,"output_index":idx,"delta":delta}),
                    ));
                }
            }
            Ev::Done {
                finish,
                prompt_tokens,
                completion_tokens,
            } => {
                if finish.is_empty() {
                    return s;
                }
                s.push_str(&self.close_text());
                s.push_str(&self.close_calls());
                let (i, o) = (prompt_tokens.unwrap_or(0), completion_tokens.unwrap_or(0));
                let mut r = self.response(if finish == "length" {
                    "incomplete"
                } else {
                    "completed"
                });
                if finish == "length" {
                    r["incomplete_details"] = json!({"reason":"max_output_tokens"});
                }
                r["usage"] = json!({"input_tokens":i,"output_tokens":o,"total_tokens":i+o,
                                    "input_tokens_details":{"cached_tokens":0},"output_tokens_details":{"reasoning_tokens":0}});
                let kind = if finish == "length" {
                    "response.incomplete"
                } else {
                    "response.completed"
                };
                s.push_str(&self.ev(kind, json!({"response": r})));
                self.finished = true;
            }
        }
        s
    }

    /// An error after the stream started: a `response.failed` event.
    pub fn error(&mut self, msg: &str) -> String {
        let mut s = self.start();
        let mut r = self.response("failed");
        r["error"] = json!({"code":"server_error","message":msg});
        s.push_str(&self.ev("response.failed", json!({"response": r})));
        self.finished = true;
        s
    }
}

/// A collected (non-streaming) answer as one Responses object.
pub fn collected_to_response(col: &Collected, model: &str) -> Value {
    let mut output = Vec::new();
    if !col.text.is_empty() {
        output.push(
            json!({"id":rand_id("msg_"),"type":"message","status":"completed","role":"assistant",
                           "content":[{"type":"output_text","text":col.text,"annotations":[]}]}),
        );
    }
    for (id, name, args) in &col.tools {
        output.push(
            json!({"id":rand_id("fc_"),"type":"function_call","status":"completed","call_id":id,"name":name,
                           "arguments": if args.is_empty() {"{}"} else {args}}),
        );
    }
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    json!({"id":rand_id("resp_"),"object":"response","created_at":created,"model":model,
           "status": if col.finish == "length" {"incomplete"} else {"completed"},"output":output,
           "output_text": col.text,
           "usage":{"input_tokens":col.prompt_tokens,"output_tokens":col.completion_tokens,"total_tokens":col.prompt_tokens+col.completion_tokens}})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape Codex 0.177 sends (captured 2026-12-12 against a local capture server).
    #[test]
    fn codex_request_translates() {
        let raw = json!({"model":"m","stream":true,"tool_choice":"auto","parallel_tool_calls":true,"store":false,
            "include":["reasoning.encrypted_content"],"reasoning":{"summary":"auto"},
            "tools":[{"type":"function","name":"exec_command","description":"run","strict":false,"parameters":{"type":"object","properties":{"cmd":{"type":"string"}}}},
                     {"type":"namespace","name":"goals","description":"x","tools":[]},
                     {"type":"web_search","external_web_access":false}],
            "input":[{"type":"message","role":"developer","content":[{"type":"input_text","text":"be careful"}]},
                     {"type":"message","role":"user","content":[{"type":"input_text","text":"make hello.py"}]},
                     {"type":"reasoning","encrypted_content":"zzz"},
                     {"type":"function_call","call_id":"call_1","name":"exec_command","arguments":"{\"cmd\":\"ls\"}"},
                     {"type":"function_call_output","call_id":"call_1","output":"a.txt"}]});
        let (b, dropped) = responses_to_internal(&raw).unwrap();
        let m = b["messages"].as_array().unwrap();
        assert_eq!(m[0], json!({"role":"system","content":"be careful"}));
        assert_eq!(m[1]["role"], "user");
        assert_eq!(m[2]["tool_calls"][0]["function"]["name"], "exec_command");
        assert_eq!(
            m[3],
            json!({"role":"tool","tool_call_id":"call_1","content":"a.txt"})
        );
        assert_eq!(b["tools"].as_array().unwrap().len(), 1);
        assert_eq!(dropped, vec!["namespace:goals", "web_search:-"]);
        assert_eq!(b["stream"], true);
    }

    #[test]
    fn stream_events_in_order() {
        let mut e = ResponsesEncoder::new("m");
        let mut s = e.start();
        s += &e.encode(&Ev::Text("hi".into()));
        s += &e.encode(&Ev::ToolStart {
            index: 0,
            id: "call_9".into(),
            name: "exec_command".into(),
        });
        s += &e.encode(&Ev::ToolArgs {
            index: 0,
            delta: "{\"cmd\":\"ls\"}".into(),
        });
        s += &e.encode(&Ev::Done {
            finish: "tool_calls".into(),
            prompt_tokens: Some(5),
            completion_tokens: Some(3),
        });
        let kinds: Vec<&str> = s
            .lines()
            .filter_map(|l| l.strip_prefix("event: "))
            .collect();
        assert_eq!(
            kinds,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.completed"
            ]
        );
        assert!(s.contains("\"call_id\":\"call_9\""));
        assert!(e.finished);
        // sequence numbers strictly increase
        let seqs: Vec<u64> = s
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .map(|d| {
                serde_json::from_str::<Value>(d).unwrap()["sequence_number"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1));
    }

    #[test]
    fn hostile_inputs_are_bounded() {
        let many = Value::Array(
            (0..MAX_ITEMS + 1)
                .map(|_| json!({"type":"message","role":"user","content":"x"}))
                .collect(),
        );
        assert!(responses_to_internal(&json!({"model":"m","input":many})).is_err());
        assert!(responses_to_internal(&json!({"model":"m"})).is_err());
        let (b, _) =
            responses_to_internal(&json!({"model":"m","input":[{"type":"evil","cmd":"rm -rf /"}]}))
                .unwrap();
        assert!(
            b["messages"].as_array().unwrap().is_empty(),
            "unknown item types are dropped"
        );
    }
}
