//! File: crates/nexus-router9/src/translate.rs
//!
//! Purpose: converts between the three wire formats the router speaks. The router's internal request is an
//! OpenAI Chat Completions body (`serde_json::Value`); its internal response is a stream of `Ev` events.
//!  - Anthropic Messages request (Claude Code) -> internal request.
//!  - internal request -> Ollama `/api/chat` and Anthropic `/messages` upstream bodies.
//!  - `Ev` stream -> OpenAI SSE chunks or Anthropic SSE events for the client, and the non-stream JSON forms.
//! Inputs: client request bodies (untrusted JSON), upstream events.
//! Outputs: JSON values and SSE text.
//! Security:
//!  - Pure data mapping, no evaluation of content (CWE-94). Unknown block types are dropped, not passed through
//!    as raw text, so a client cannot smuggle fields into an upstream it was not meant for (CWE-915).
//!  - Image data URLs are split into media type + base64 without decoding; sizes are bounded by the server's
//!    body limit (CWE-400).
//!  - Tool-call ids the router invents come from the OS CSPRNG (CWE-330).
//! Dependencies: serde_json, getrandom.

use serde_json::{json, Map, Value};

/// One event of a model's answer, independent of wire format.
#[derive(Clone, Debug, PartialEq)]
pub enum Ev {
    /// Router status for the person (loading, waiting, falling back). Never part of the answer text.
    Status(String),
    /// Answer text.
    Text(String),
    /// Reasoning / thinking text.
    Reasoning(String),
    /// A tool call starts (index is per answer, 0-based).
    ToolStart {
        index: usize,
        id: String,
        name: String,
    },
    /// More JSON argument text for a started tool call.
    ToolArgs { index: usize, delta: String },
    /// The answer finished. `finish` uses OpenAI words: stop, length, tool_calls, content_filter.
    Done {
        finish: String,
        prompt_tokens: Option<u64>,
        completion_tokens: Option<u64>,
    },
}

/// Random hex id from the OS CSPRNG.
pub fn rand_id(prefix: &str) -> String {
    let mut b = [0u8; 12];
    // SECURITY: OS CSPRNG (CWE-330); a failure is impossible in practice, fall back to the clock rather than panic.
    if getrandom::getrandom(&mut b).is_err() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        b[..12].copy_from_slice(&t.to_le_bytes()[..12]);
    }
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{prefix}{hex}")
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(|b| match b.get("type").and_then(Value::as_str) {
                Some("text") | Some("input_text") | Some("output_text") => {
                    b.get("text").and_then(Value::as_str).map(str::to_string)
                }
                None => b.as_str().map(str::to_string),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Anthropic Messages -> internal (OpenAI) request
// ---------------------------------------------------------------------------------------------------------------

/// Converts an Anthropic Messages request into the internal OpenAI-shaped request.
/// Returns the body and whether the client asked for thinking.
pub fn anthropic_to_internal(body: &Value) -> (Value, bool) {
    let mut msgs: Vec<Value> = Vec::new();
    match body.get("system") {
        Some(Value::String(s)) if !s.is_empty() => msgs.push(json!({"role":"system","content":s})),
        Some(Value::Array(a)) => {
            let t = text_of(&Value::Array(a.clone()));
            if !t.is_empty() {
                msgs.push(json!({"role":"system","content":t}));
            }
        }
        _ => {}
    }
    for m in body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
        let content = m.get("content").cloned().unwrap_or(Value::Null);
        let blocks = match content {
            Value::String(s) => vec![json!({"type":"text","text":s})],
            Value::Array(a) => a,
            _ => vec![],
        };
        if role == "assistant" {
            let mut text = String::new();
            let mut calls = Vec::new();
            for b in &blocks {
                match b.get("type").and_then(Value::as_str) {
                    Some("text") => text.push_str(b.get("text").and_then(Value::as_str).unwrap_or("")),
                    Some("tool_use") => calls.push(json!({
                        "id": b.get("id").cloned().unwrap_or(json!(rand_id("call_"))),
                        "type":"function",
                        "function":{"name": b.get("name").cloned().unwrap_or(json!("tool")),
                                    "arguments": b.get("input").map(|i| i.to_string()).unwrap_or_else(|| "{}".into())}
                    })),
                    // thinking / redacted_thinking: not replayed to other models (signatures are provider-bound).
                    _ => {}
                }
            }
            let mut o = json!({"role":"assistant","content":text});
            if !calls.is_empty() {
                o["tool_calls"] = Value::Array(calls);
            }
            msgs.push(o);
        } else {
            // Tool results must come right after the assistant turn, before the user's own text.
            let mut parts: Vec<Value> = Vec::new();
            for b in &blocks {
                match b.get("type").and_then(Value::as_str) {
                    Some("tool_result") => {
                        let mut t = text_of(b.get("content").unwrap_or(&Value::Null));
                        if b.get("is_error").and_then(Value::as_bool) == Some(true) {
                            t = format!("[tool error] {t}");
                        }
                        msgs.push(json!({"role":"tool","tool_call_id": b.get("tool_use_id").cloned().unwrap_or(Value::Null),"content":t}));
                    }
                    Some("text") => parts.push(
                        json!({"type":"text","text": b.get("text").cloned().unwrap_or(json!(""))}),
                    ),
                    Some("image") => {
                        let src = b.get("source").cloned().unwrap_or(Value::Null);
                        if src.get("type").and_then(Value::as_str) == Some("base64") {
                            let mt = src
                                .get("media_type")
                                .and_then(Value::as_str)
                                .unwrap_or("image/png");
                            let data = src.get("data").and_then(Value::as_str).unwrap_or("");
                            parts.push(json!({"type":"image_url","image_url":{"url": format!("data:{mt};base64,{data}")}}));
                        } else if let Some(u) = src.get("url").and_then(Value::as_str) {
                            parts.push(json!({"type":"image_url","image_url":{"url": u}}));
                        }
                    }
                    _ => {}
                }
            }
            if !parts.is_empty() {
                let only_text = parts.iter().all(|p| p["type"] == "text");
                let content = if only_text {
                    Value::String(
                        parts
                            .iter()
                            .map(|p| p["text"].as_str().unwrap_or(""))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    )
                } else {
                    Value::Array(parts)
                };
                msgs.push(json!({"role":"user","content":content}));
            }
        }
    }
    let mut out = json!({"model": body.get("model").cloned().unwrap_or(json!("")), "messages": msgs,
                         "stream": body.get("stream").and_then(Value::as_bool).unwrap_or(false)});
    if let Some(v) = body.get("max_tokens") {
        out["max_tokens"] = v.clone();
    }
    for k in ["temperature", "top_p"] {
        if let Some(v) = body.get(k) {
            out[k] = v.clone();
        }
    }
    if let Some(s) = body.get("stop_sequences") {
        out["stop"] = s.clone();
    }
    // Only custom (function) tools map across; Anthropic server tools (web_search_*, bash_*, ...) have a `type`.
    let tools: Vec<Value> = body
        .get("tools")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|t| t.get("type").is_none_or(|ty| ty == "custom") && t.get("name").is_some())
                .map(|t| json!({"type":"function","function":{"name":t["name"],"description":t.get("description").cloned().unwrap_or(json!("")),
                                 "parameters": t.get("input_schema").cloned().unwrap_or(json!({"type":"object"}))}}))
                .collect()
        })
        .unwrap_or_default();
    if !tools.is_empty() {
        out["tools"] = Value::Array(tools);
        if let Some(tc) = body.get("tool_choice") {
            out["tool_choice"] = match tc.get("type").and_then(Value::as_str) {
                Some("any") => json!("required"),
                Some("tool") => {
                    json!({"type":"function","function":{"name": tc.get("name").cloned().unwrap_or(json!(""))}})
                }
                Some("none") => json!("none"),
                _ => json!("auto"),
            };
        }
    }
    let thinking = body
        .get("thinking")
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
        == Some("enabled");
    (out, thinking)
}

/// Largest `nexus_max_think_tokens` a NEXUS runtime accepts (`MAX_MIN_THINK_TOKENS` there).
pub const MAX_THINK_TOKENS: u64 = 16_384;

/// `BML-11`: the thinking budget of an Anthropic request, `"thinking": {"type": "enabled", "budget_tokens": n}`.
///
/// `None` when there is none, or when it is not a whole number above 0: the router has always ignored this field, and
/// most models it routes to cannot use it, so a broken budget is no reason to refuse the request.
/// Security: only a number leaves this function (CWE-20); it can only shorten a model's thinking (CWE-400).
pub fn anthropic_think_budget(body: &Value) -> Option<u64> {
    let thinking = body.get("thinking")?;
    if thinking.get("type").and_then(Value::as_str) != Some("enabled") {
        return None;
    }
    thinking
        .get("budget_tokens")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
}

/// `BML-11`: the thinking cap an OpenAI-style client asked for with NEXUS's own field `nexus_max_think_tokens`.
/// `Ok(None)` when the field is absent, `null` or 0 (0 means "no cap", as in the runtime).
///
/// # Errors
/// A short message when the value is not a whole number from 0 to [`MAX_THINK_TOKENS`]. The runtime refuses the same
/// values, and a client that names this field expects it to be used, so it is not silently left out (CWE-20, CWE-754).
pub fn openai_think_budget(body: &Value) -> Result<Option<u64>, String> {
    match body.get("nexus_max_think_tokens") {
        None | Some(Value::Null) => Ok(None),
        Some(n) => match n.as_u64() {
            Some(0) => Ok(None),
            Some(n) if n <= MAX_THINK_TOKENS => Ok(Some(n)),
            _ => Err(format!(
                "nexus_max_think_tokens must be a whole number from 0 to {MAX_THINK_TOKENS}"
            )),
        },
    }
}

/// Whether an OpenAI-shaped request asks for reasoning.
pub fn openai_wants_thinking(body: &Value) -> bool {
    body.get("reasoning_effort").is_some_and(|v| v != "none")
        || body.get("reasoning").is_some_and(|v| !v.is_null())
}

// ---------------------------------------------------------------------------------------------------------------
// internal -> upstream bodies
// ---------------------------------------------------------------------------------------------------------------

/// Builds an Ollama `/api/chat` body. `num_ctx`, `keep_alive` and `think` are the router's decisions.
pub fn internal_to_ollama(
    model: &str,
    body: &Value,
    num_ctx: u32,
    num_predict: Option<u64>,
    keep_alive: &str,
    think: Option<bool>,
) -> Value {
    let msgs = body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut names = std::collections::HashMap::new();
    for m in &msgs {
        for c in m
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(id), Some(n)) = (
                c.get("id").and_then(Value::as_str),
                c.pointer("/function/name").and_then(Value::as_str),
            ) {
                names.insert(id.to_string(), n.to_string());
            }
        }
    }
    let mut out_msgs = Vec::new();
    for m in &msgs {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
        let mut images = Vec::new();
        let content = match m.get("content") {
            Some(Value::Array(parts)) => {
                let mut t = Vec::new();
                for p in parts {
                    match p.get("type").and_then(Value::as_str) {
                        Some("image_url") => {
                            let u = p
                                .pointer("/image_url/url")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Some((_, b64)) = u.split_once(";base64,") {
                                images.push(Value::String(b64.to_string()));
                            }
                        }
                        _ => {
                            if let Some(s) = p.get("text").and_then(Value::as_str) {
                                t.push(s.to_string());
                            }
                        }
                    }
                }
                t.join("\n")
            }
            Some(v) => text_of(v),
            None => String::new(),
        };
        let mut o =
            json!({"role": if role == "developer" {"system"} else {role}, "content": content});
        if !images.is_empty() {
            o["images"] = Value::Array(images);
        }
        if role == "tool" {
            let id = m.get("tool_call_id").and_then(Value::as_str).unwrap_or("");
            o["tool_name"] = json!(names
                .get(id)
                .cloned()
                .or_else(|| m.get("name").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| "tool".into()));
        }
        if let Some(calls) = m.get("tool_calls").and_then(Value::as_array) {
            o["tool_calls"] = Value::Array(
                calls
                    .iter()
                    .map(|c| {
                        let args = c.pointer("/function/arguments").cloned().unwrap_or(json!({}));
                        let args = match args {
                            Value::String(s) => serde_json::from_str(&s).unwrap_or(json!({})),
                            v => v,
                        };
                        json!({"function":{"name": c.pointer("/function/name").cloned().unwrap_or(json!("tool")), "arguments": args}})
                    })
                    .collect(),
            );
        }
        out_msgs.push(o);
    }
    let mut options = Map::new();
    options.insert("num_ctx".into(), json!(num_ctx));
    if let Some(n) = num_predict {
        options.insert("num_predict".into(), json!(n));
    }
    for k in ["temperature", "top_p", "seed"] {
        if let Some(v) = body.get(k) {
            options.insert(k.into(), v.clone());
        }
    }
    if let Some(s) = body.get("stop") {
        options.insert(
            "stop".into(),
            if s.is_string() { json!([s]) } else { s.clone() },
        );
    }
    let mut out = json!({"model": model, "messages": out_msgs, "stream": true, "keep_alive": crate::ollama::keep_alive_json(keep_alive), "options": options});
    if let Some(t) = body
        .get("tools")
        .filter(|t| t.as_array().is_some_and(|a| !a.is_empty()))
    {
        out["tools"] = t.clone();
    }
    if let Some(t) = think {
        out["think"] = json!(t);
    }
    out
}

/// Builds an Anthropic `/messages` body from the internal request.
pub fn internal_to_anthropic(model: &str, body: &Value) -> Value {
    let mut system = Vec::new();
    let mut msgs: Vec<Value> = Vec::new();
    for m in body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
        match role {
            "system" | "developer" => {
                system.push(text_of(m.get("content").unwrap_or(&Value::Null)))
            }
            "tool" => {
                let block = json!({"type":"tool_result","tool_use_id": m.get("tool_call_id").cloned().unwrap_or(json!("")),
                                   "content": text_of(m.get("content").unwrap_or(&Value::Null))});
                push_block(&mut msgs, "user", block);
            }
            "assistant" => {
                let t = text_of(m.get("content").unwrap_or(&Value::Null));
                if !t.is_empty() {
                    push_block(&mut msgs, "assistant", json!({"type":"text","text":t}));
                }
                for c in m
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                {
                    let args = c
                        .pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or(json!({}));
                    push_block(
                        &mut msgs,
                        "assistant",
                        json!({"type":"tool_use","id":c.get("id").cloned().unwrap_or(json!(rand_id("toolu_"))),
                                                               "name":c.pointer("/function/name").cloned().unwrap_or(json!("tool")),"input":args}),
                    );
                }
            }
            _ => match m.get("content") {
                Some(Value::Array(parts)) => {
                    for p in parts {
                        if p.get("type").and_then(Value::as_str) == Some("image_url") {
                            let u = p
                                .pointer("/image_url/url")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Some((head, b64)) = u.split_once(";base64,") {
                                let mt = head.trim_start_matches("data:");
                                push_block(
                                    &mut msgs,
                                    "user",
                                    json!({"type":"image","source":{"type":"base64","media_type":mt,"data":b64}}),
                                );
                            }
                        } else if let Some(s) = p.get("text").and_then(Value::as_str) {
                            push_block(&mut msgs, "user", json!({"type":"text","text":s}));
                        }
                    }
                }
                Some(v) => push_block(&mut msgs, "user", json!({"type":"text","text": text_of(v)})),
                None => {}
            },
        }
    }
    let mut out = json!({"model": model, "messages": msgs, "stream": true,
                         "max_tokens": body.get("max_tokens").or(body.get("max_completion_tokens")).cloned().unwrap_or(json!(4096))});
    if !system.is_empty() {
        out["system"] = json!(system.join("\n\n"));
    }
    for k in ["temperature", "top_p"] {
        if let Some(v) = body.get(k) {
            out[k] = v.clone();
        }
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        out["tools"] = Value::Array(
            tools
                .iter()
                .filter_map(|t| t.get("function"))
                .map(|f| json!({"name": f["name"], "description": f.get("description").cloned().unwrap_or(json!("")),
                                 "input_schema": f.get("parameters").cloned().unwrap_or(json!({"type":"object"}))}))
                .collect(),
        );
    }
    out
}

fn push_block(msgs: &mut Vec<Value>, role: &str, block: Value) {
    if let Some(last) = msgs.last_mut() {
        if last["role"] == role {
            if let Some(a) = last["content"].as_array_mut() {
                a.push(block);
                return;
            }
        }
    }
    msgs.push(json!({"role": role, "content": [block]}));
}

// ---------------------------------------------------------------------------------------------------------------
// upstream stream parsers -> Ev
// ---------------------------------------------------------------------------------------------------------------

/// Parses one Ollama NDJSON line. `tool_index` counts tool calls already emitted.
pub fn ollama_line(
    line: &str,
    tool_index: &mut usize,
    saw_tool: &mut bool,
) -> Result<Vec<Ev>, String> {
    let v: Value = serde_json::from_str(line)
        .map_err(|_| "upstream sent a line that is not JSON".to_string())?;
    if let Some(e) = v.get("error") {
        return Err(text_of(e));
    }
    let mut out = Vec::new();
    if let Some(m) = v.get("message") {
        if let Some(t) = m
            .get("thinking")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.push(Ev::Reasoning(t.to_string()));
        }
        if let Some(t) = m
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.push(Ev::Text(t.to_string()));
        }
        for c in m
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = c
                .pointer("/function/name")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_string();
            let args = c
                .pointer("/function/arguments")
                .map(|a| {
                    if let Value::String(s) = a {
                        s.clone()
                    } else {
                        a.to_string()
                    }
                })
                .unwrap_or_else(|| "{}".into());
            out.push(Ev::ToolStart {
                index: *tool_index,
                id: rand_id("call_"),
                name,
            });
            out.push(Ev::ToolArgs {
                index: *tool_index,
                delta: args,
            });
            *tool_index += 1;
            *saw_tool = true;
        }
    }
    if v.get("done").and_then(Value::as_bool) == Some(true) {
        let reason = v
            .get("done_reason")
            .and_then(Value::as_str)
            .unwrap_or("stop");
        let finish = if *saw_tool {
            "tool_calls"
        } else if reason == "length" {
            "length"
        } else {
            "stop"
        };
        out.push(Ev::Done {
            finish: finish.into(),
            prompt_tokens: v.get("prompt_eval_count").and_then(Value::as_u64),
            completion_tokens: v.get("eval_count").and_then(Value::as_u64),
        });
    }
    Ok(out)
}

/// Parses one OpenAI SSE `data:` payload (without the prefix).
pub fn openai_chunk(
    data: &str,
    ids: &mut std::collections::HashMap<usize, bool>,
) -> Result<Vec<Ev>, String> {
    if data.trim() == "[DONE]" {
        return Ok(vec![]);
    }
    let v: Value = serde_json::from_str(data)
        .map_err(|_| "upstream sent an SSE frame that is not JSON".to_string())?;
    if let Some(e) = v.get("error") {
        return Err(e.get("message").map(text_of).unwrap_or_else(|| text_of(e)));
    }
    let mut out = Vec::new();
    let usage = v.get("usage");
    if let Some(ch) = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        let d = ch
            .get("delta")
            .or(ch.get("message"))
            .cloned()
            .unwrap_or(Value::Null);
        for k in ["reasoning_content", "reasoning"] {
            if let Some(t) = d.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                out.push(Ev::Reasoning(t.into()));
            }
        }
        if let Some(t) = d
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.push(Ev::Text(t.into()));
        }
        for (pos, c) in d
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let idx = c
                .get("index")
                .and_then(Value::as_u64)
                .map(|i| i as usize)
                .unwrap_or(pos);
            if let std::collections::hash_map::Entry::Vacant(e) = ids.entry(idx) {
                e.insert(true);
                let id = c
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| rand_id("call_"));
                let name = c
                    .pointer("/function/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                out.push(Ev::ToolStart {
                    index: idx,
                    id,
                    name,
                });
            }
            if let Some(a) = c
                .pointer("/function/arguments")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.push(Ev::ToolArgs {
                    index: idx,
                    delta: a.into(),
                });
            }
        }
        if let Some(f) = ch.get("finish_reason").and_then(Value::as_str) {
            out.push(Ev::Done {
                finish: f.into(),
                prompt_tokens: usage
                    .and_then(|u| u.get("prompt_tokens"))
                    .and_then(Value::as_u64),
                completion_tokens: usage
                    .and_then(|u| u.get("completion_tokens"))
                    .and_then(Value::as_u64),
            });
        }
    } else if let Some(u) = usage {
        // Usage-only final chunk (stream_options.include_usage): reported as a zero-content Done update.
        out.push(Ev::Done {
            finish: String::new(),
            prompt_tokens: u.get("prompt_tokens").and_then(Value::as_u64),
            completion_tokens: u.get("completion_tokens").and_then(Value::as_u64),
        });
    }
    Ok(out)
}

/// Parses one Anthropic SSE event payload. `blocks` maps content block index -> tool index (if a tool).
pub fn anthropic_event(
    data: &str,
    blocks: &mut std::collections::HashMap<u64, usize>,
    next_tool: &mut usize,
    usage_in: &mut Option<u64>,
) -> Result<Vec<Ev>, String> {
    let v: Value = serde_json::from_str(data)
        .map_err(|_| "upstream sent an SSE frame that is not JSON".to_string())?;
    let mut out = Vec::new();
    match v.get("type").and_then(Value::as_str) {
        Some("error") => {
            return Err(v
                .pointer("/error/message")
                .map(text_of)
                .unwrap_or_else(|| "upstream error".into()))
        }
        Some("message_start") => {
            *usage_in = v
                .pointer("/message/usage/input_tokens")
                .and_then(Value::as_u64)
        }
        Some("content_block_start") => {
            let i = v.get("index").and_then(Value::as_u64).unwrap_or(0);
            let b = v.get("content_block").cloned().unwrap_or(Value::Null);
            if b.get("type").and_then(Value::as_str) == Some("tool_use") {
                let t = *next_tool;
                *next_tool += 1;
                blocks.insert(i, t);
                out.push(Ev::ToolStart {
                    index: t,
                    id: b
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("toolu")
                        .into(),
                    name: b
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .into(),
                });
            }
        }
        Some("content_block_delta") => {
            let i = v.get("index").and_then(Value::as_u64).unwrap_or(0);
            let d = v.get("delta").cloned().unwrap_or(Value::Null);
            match d.get("type").and_then(Value::as_str) {
                Some("text_delta") => out.push(Ev::Text(
                    d.get("text").and_then(Value::as_str).unwrap_or("").into(),
                )),
                Some("thinking_delta") => out.push(Ev::Reasoning(
                    d.get("thinking")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .into(),
                )),
                Some("input_json_delta") => {
                    if let Some(t) = blocks.get(&i) {
                        out.push(Ev::ToolArgs {
                            index: *t,
                            delta: d
                                .get("partial_json")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .into(),
                        });
                    }
                }
                _ => {}
            }
        }
        Some("message_delta") => {
            let sr = v
                .pointer("/delta/stop_reason")
                .and_then(Value::as_str)
                .unwrap_or("end_turn");
            let finish = match sr {
                "tool_use" => "tool_calls",
                "max_tokens" => "length",
                "refusal" => "content_filter",
                _ => "stop",
            };
            out.push(Ev::Done {
                finish: finish.into(),
                prompt_tokens: *usage_in,
                completion_tokens: v.pointer("/usage/output_tokens").and_then(Value::as_u64),
            });
        }
        _ => {}
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Ev -> client wire formats
// ---------------------------------------------------------------------------------------------------------------

/// Which API the client called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientApi {
    Openai,
    Anthropic,
}

/// Turns `Ev`s into SSE text for one client response. Keeps the per-format state (open blocks, indexes).
pub struct SseEncoder {
    api: ClientApi,
    id: String,
    model: String,
    created: u64,
    started: bool,
    /// Anthropic: index of the open content block and its kind.
    open: Option<(usize, &'static str)>,
    next_block: usize,
    tool_block: std::collections::HashMap<usize, usize>,
    out_tokens: u64,
    pub finished: bool,
}

impl SseEncoder {
    pub fn new(api: ClientApi, model: &str) -> Self {
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        SseEncoder {
            api,
            id: rand_id(if api == ClientApi::Anthropic {
                "msg_"
            } else {
                "chatcmpl-"
            }),
            model: model.to_string(),
            created,
            started: false,
            open: None,
            next_block: 0,
            tool_block: Default::default(),
            out_tokens: 0,
            finished: false,
        }
    }

    fn ev(name: &str, data: Value) -> String {
        format!("event: {name}\ndata: {data}\n\n")
    }

    fn oa(&self, delta: Value, finish: Option<&str>, usage: Option<Value>) -> String {
        let mut c = json!({"id":self.id,"object":"chat.completion.chunk","created":self.created,"model":self.model,
                           "choices":[{"index":0,"delta":delta,"finish_reason":finish}]});
        if let Some(u) = usage {
            c["usage"] = u;
        }
        format!("data: {c}\n\n")
    }

    /// Opening bytes, sent at once so the client sees a live response while the model loads.
    pub fn start(&mut self) -> String {
        if self.started {
            return String::new();
        }
        self.started = true;
        match self.api {
            ClientApi::Anthropic => Self::ev(
                "message_start",
                json!({"type":"message_start","message":{"id":self.id,"type":"message","role":"assistant","model":self.model,
                "content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}}}),
            ),
            ClientApi::Openai => self.oa(json!({"role":"assistant","content":""}), None, None),
        }
    }

    /// A keep-alive the client ignores: an SSE comment (OpenAI) or a `ping` event (Anthropic).
    /// SECURITY: the status text is single-line and capped so it cannot inject SSE fields (CWE-93).
    pub fn heartbeat(&self, status: &str) -> String {
        let s: String = status
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        match self.api {
            ClientApi::Anthropic => format!(
                ": nexus-router9 {s}\n\n{}",
                Self::ev("ping", json!({"type":"ping"}))
            ),
            ClientApi::Openai => format!(": nexus-router9 {s}\n\n"),
        }
    }

    fn close_block(&mut self) -> String {
        match self.open.take() {
            Some((i, _)) => Self::ev(
                "content_block_stop",
                json!({"type":"content_block_stop","index":i}),
            ),
            None => String::new(),
        }
    }

    fn open_block(&mut self, kind: &'static str, block: Value) -> String {
        let mut s = self.close_block();
        let i = self.next_block;
        self.next_block += 1;
        self.open = Some((i, kind));
        s.push_str(&Self::ev(
            "content_block_start",
            json!({"type":"content_block_start","index":i,"content_block":block}),
        ));
        s
    }

    /// Encodes one event.
    pub fn encode(&mut self, ev: &Ev) -> String {
        let mut s = self.start();
        match (self.api, ev) {
            (_, Ev::Status(st)) => s.push_str(&self.heartbeat(st)),
            (ClientApi::Openai, Ev::Text(t)) => s.push_str(&self.oa(json!({"content":t}), None, None)),
            (ClientApi::Openai, Ev::Reasoning(t)) => s.push_str(&self.oa(json!({"reasoning_content":t}), None, None)),
            (ClientApi::Openai, Ev::ToolStart { index, id, name }) => {
                s.push_str(&self.oa(json!({"tool_calls":[{"index":index,"id":id,"type":"function","function":{"name":name,"arguments":""}}]}), None, None))
            }
            (ClientApi::Openai, Ev::ToolArgs { index, delta }) => {
                s.push_str(&self.oa(json!({"tool_calls":[{"index":index,"function":{"arguments":delta}}]}), None, None))
            }
            (ClientApi::Openai, Ev::Done { finish, prompt_tokens, completion_tokens }) => {
                if finish.is_empty() {
                    return s;
                }
                let usage = json!({"prompt_tokens":prompt_tokens.unwrap_or(0),"completion_tokens":completion_tokens.unwrap_or(0),
                                   "total_tokens":prompt_tokens.unwrap_or(0)+completion_tokens.unwrap_or(0)});
                s.push_str(&self.oa(json!({}), Some(finish), Some(usage)));
                s.push_str("data: [DONE]\n\n");
                self.finished = true;
            }
            (ClientApi::Anthropic, Ev::Text(t)) => {
                if !matches!(self.open, Some((_, "text"))) {
                    s.push_str(&self.open_block("text", json!({"type":"text","text":""})));
                }
                let i = self.open.map(|o| o.0).unwrap_or(0);
                s.push_str(&Self::ev("content_block_delta", json!({"type":"content_block_delta","index":i,"delta":{"type":"text_delta","text":t}})));
            }
            (ClientApi::Anthropic, Ev::Reasoning(_)) => {
                // Thinking from a non-Anthropic model has no valid signature; Claude clients reject unsigned
                // thinking blocks on the next turn, so it is not forwarded (it stays visible in router status).
            }
            (ClientApi::Anthropic, Ev::ToolStart { index, id, name }) => {
                let tid = if id.starts_with("toolu_") { id.clone() } else { format!("toolu_{}", id.trim_start_matches("call_")) };
                s.push_str(&self.open_block("tool", json!({"type":"tool_use","id":tid,"name":name,"input":{}})));
                self.tool_block.insert(*index, self.open.map(|o| o.0).unwrap_or(0));
            }
            (ClientApi::Anthropic, Ev::ToolArgs { index, delta }) => {
                if let Some(b) = self.tool_block.get(index).copied() {
                    s.push_str(&Self::ev("content_block_delta", json!({"type":"content_block_delta","index":b,"delta":{"type":"input_json_delta","partial_json":delta}})));
                }
            }
            (ClientApi::Anthropic, Ev::Done { finish, prompt_tokens, completion_tokens }) => {
                if finish.is_empty() {
                    return s;
                }
                s.push_str(&self.close_block());
                self.out_tokens = completion_tokens.unwrap_or(0);
                let sr = match finish.as_str() {
                    "tool_calls" => "tool_use",
                    "length" => "max_tokens",
                    "content_filter" => "refusal",
                    _ => "end_turn",
                };
                s.push_str(&Self::ev("message_delta", json!({"type":"message_delta","delta":{"stop_reason":sr,"stop_sequence":null},
                    "usage":{"input_tokens":prompt_tokens.unwrap_or(0),"output_tokens":self.out_tokens}})));
                s.push_str(&Self::ev("message_stop", json!({"type":"message_stop"})));
                self.finished = true;
            }
        }
        s
    }

    /// An error after the stream started (headers already sent): an SSE error frame the client understands.
    pub fn error(&mut self, msg: &str) -> String {
        let mut s = self.start();
        match self.api {
            ClientApi::Anthropic => {
                s.push_str(&self.close_block());
                s.push_str(&Self::ev(
                    "error",
                    json!({"type":"error","error":{"type":"overloaded_error","message":msg}}),
                ));
            }
            ClientApi::Openai => {
                s.push_str(&format!(
                    "data: {}\n\n",
                    json!({"error":{"message":msg,"type":"router_error"}})
                ));
                s.push_str("data: [DONE]\n\n");
            }
        }
        self.finished = true;
        s
    }
}

/// Collected answer for non-streaming clients.
#[derive(Default, Debug)]
pub struct Collected {
    pub text: String,
    pub reasoning: String,
    pub tools: Vec<(String, String, String)>,
    pub finish: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

impl Collected {
    pub fn push(&mut self, ev: &Ev) {
        match ev {
            Ev::Text(t) => self.text.push_str(t),
            Ev::Reasoning(t) => self.reasoning.push_str(t),
            Ev::ToolStart { index, id, name } => {
                while self.tools.len() <= *index {
                    self.tools.push(Default::default());
                }
                self.tools[*index].0 = id.clone();
                self.tools[*index].1 = name.clone();
            }
            Ev::ToolArgs { index, delta } => {
                if let Some(t) = self.tools.get_mut(*index) {
                    t.2.push_str(delta);
                }
            }
            Ev::Done {
                finish,
                prompt_tokens,
                completion_tokens,
            } => {
                if !finish.is_empty() {
                    self.finish = finish.clone();
                }
                if let Some(p) = prompt_tokens {
                    self.prompt_tokens = *p;
                }
                if let Some(c) = completion_tokens {
                    self.completion_tokens = *c;
                }
            }
            Ev::Status(_) => {}
        }
    }

    pub fn has_content(&self) -> bool {
        !self.text.trim().is_empty() || !self.tools.is_empty()
    }

    pub fn to_openai(&self, model: &str) -> Value {
        let mut msg = json!({"role":"assistant","content":self.text});
        if !self.reasoning.is_empty() {
            msg["reasoning_content"] = json!(self.reasoning);
        }
        if !self.tools.is_empty() {
            msg["tool_calls"] = Value::Array(self.tools.iter().map(|(id, n, a)| json!({"id":id,"type":"function","function":{"name":n,"arguments": if a.is_empty() {"{}"} else {a}}})).collect());
        }
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        json!({"id":rand_id("chatcmpl-"),"object":"chat.completion","created":created,"model":model,
               "choices":[{"index":0,"message":msg,"finish_reason": if self.finish.is_empty() {"stop"} else {&self.finish}}],
               "usage":{"prompt_tokens":self.prompt_tokens,"completion_tokens":self.completion_tokens,"total_tokens":self.prompt_tokens+self.completion_tokens}})
    }

    pub fn to_anthropic(&self, model: &str) -> Value {
        let mut content = Vec::new();
        if !self.text.is_empty() {
            content.push(json!({"type":"text","text":self.text}));
        }
        for (id, n, a) in &self.tools {
            let input: Value = serde_json::from_str(a).unwrap_or(json!({}));
            let tid = if id.starts_with("toolu_") {
                id.clone()
            } else {
                format!("toolu_{}", id.trim_start_matches("call_"))
            };
            content.push(json!({"type":"tool_use","id":tid,"name":n,"input":input}));
        }
        let sr = match self.finish.as_str() {
            "tool_calls" => "tool_use",
            "length" => "max_tokens",
            "content_filter" => "refusal",
            _ => "end_turn",
        };
        json!({"id":rand_id("msg_"),"type":"message","role":"assistant","model":model,"content":content,"stop_reason":sr,"stop_sequence":null,
               "usage":{"input_tokens":self.prompt_tokens,"output_tokens":self.completion_tokens}})
    }
}

/// NEXUS addition, "tool-call rescue": small local models (seen with llama3.2:1b under Hermes) often write the tool
/// call as JSON text instead of a native call, so the agent sees prose and nothing happens. When the WHOLE answer is
/// one JSON object naming a tool the client offered, it is turned into a real tool call.
/// Accepted shapes: `{"name":N,"arguments"|"parameters":{..}}`, `{"type":"function","function":{"name":N,...}}`,
/// optionally inside one ```json fence.
/// SECURITY: only names from the request's own tool list are accepted and arguments must be a JSON object, so text
/// can never call a tool the client did not offer (CWE-20 allow-list; no new capability is created).
pub fn rescue_tool_call(text: &str, offered: &[String]) -> Option<(String, String)> {
    let mut t = text.trim();
    if let Some(inner) = t.strip_prefix("```json").or_else(|| t.strip_prefix("```")) {
        t = inner.trim().strip_suffix("```")?.trim();
    }
    if !t.starts_with('{') || t.len() > 256 * 1024 {
        return None;
    }
    let v: Value = serde_json::from_str(t).ok()?;
    let f = v.get("function").filter(|f| f.is_object()).unwrap_or(&v);
    let name = f.get("name")?.as_str()?;
    if !offered.iter().any(|o| o == name) {
        return None;
    }
    let args = f
        .get("arguments")
        .or_else(|| f.get("parameters"))
        .cloned()
        .unwrap_or(json!({}));
    let args = match args {
        Value::String(s) => serde_json::from_str::<Value>(&s).ok()?,
        a => a,
    };
    if !args.is_object() {
        return None;
    }
    Some((name.to_string(), args.to_string()))
}

/// Names of the function tools a request offers.
pub fn offered_tools(body: &Value) -> Vec<String> {
    body.get("tools")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|t| {
                    t.pointer("/function/name")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `BML-11`: only a real budget is passed on; a broken one is left out on the Anthropic route, where the router has
    /// always ignored the field, and refused for NEXUS's own field (CWE-20).
    #[test]
    fn thinking_budgets_are_read_or_refused() {
        let anthropic = |t: Value| anthropic_think_budget(&json!({ "thinking": t }));
        assert_eq!(
            anthropic(json!({"type":"enabled","budget_tokens":1024})),
            Some(1024)
        );
        for none in [
            Value::Null,
            json!("enabled"),
            json!({"budget_tokens":1024}),
            json!({"type":"disabled","budget_tokens":1024}),
            json!({"type":"adaptive"}),
            json!({"type":"enabled"}),
            json!({"type":"enabled","budget_tokens":0}),
            json!({"type":"enabled","budget_tokens":-1}),
            json!({"type":"enabled","budget_tokens":1.5}),
            json!({"type":"enabled","budget_tokens":"1024"}),
        ] {
            assert_eq!(anthropic(none.clone()), None, "{none}");
        }
        assert_eq!(anthropic_think_budget(&json!({})), None);

        let own = |n: Value| openai_think_budget(&json!({ "nexus_max_think_tokens": n }));
        assert_eq!(openai_think_budget(&json!({})), Ok(None));
        assert_eq!(own(Value::Null), Ok(None));
        assert_eq!(own(json!(0)), Ok(None));
        assert_eq!(own(json!(1)), Ok(Some(1)));
        assert_eq!(own(json!(MAX_THINK_TOKENS)), Ok(Some(MAX_THINK_TOKENS)));
        for bad in [
            json!(MAX_THINK_TOKENS + 1),
            json!(-1),
            json!(1.5),
            json!("64"),
            json!([64]),
            json!(true),
        ] {
            assert!(own(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn anthropic_request_maps_tools_results_and_images() {
        let b = json!({"model":"claude-sonnet","max_tokens":100,"stream":true,
            "system":[{"type":"text","text":"be brief"}],
            "tools":[{"name":"Write","description":"write a file","input_schema":{"type":"object"}},{"type":"web_search_20250305","name":"web_search"}],
            "messages":[{"role":"user","content":"hi"},
                        {"role":"assistant","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"toolu_1","name":"Write","input":{"p":"a"}}]},
                        {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"done"},{"type":"text","text":"next"},
                                                   {"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}],
            "thinking":{"type":"enabled","budget_tokens":1000}});
        let (o, think) = anthropic_to_internal(&b);
        assert!(think);
        let m = o["messages"].as_array().unwrap();
        assert_eq!(m[0]["role"], "system");
        assert_eq!(
            m[2]["tool_calls"][0]["function"]["arguments"],
            "{\"p\":\"a\"}"
        );
        assert_eq!(m[3]["role"], "tool");
        assert_eq!(
            m[4]["content"][1]["image_url"]["url"],
            "data:image/png;base64,AAAA"
        );
        assert_eq!(
            o["tools"].as_array().unwrap().len(),
            1,
            "server tools are dropped"
        );
        let ol = internal_to_ollama("q", &o, 16384, Some(50), "30m", Some(false));
        assert_eq!(ol["options"]["num_ctx"], 16384);
        assert_eq!(ol["keep_alive"], "30m");
        assert_eq!(ol["messages"][3]["tool_name"], "Write");
        assert_eq!(ol["messages"][4]["images"][0], "AAAA");
        assert_eq!(
            ol["messages"][2]["tool_calls"][0]["function"]["arguments"]["p"],
            "a"
        );
        let an = internal_to_anthropic("m", &o);
        assert_eq!(an["system"], "be brief");
        assert_eq!(an["messages"][1]["content"][1]["type"], "tool_use");
        assert_eq!(an["messages"][2]["content"][0]["type"], "tool_result");
    }

    #[test]
    fn ollama_stream_parses_tools_and_done() {
        let (mut i, mut t) = (0, false);
        let e = ollama_line(r#"{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"Write","arguments":{"x":1}}}]},"done":false}"#, &mut i, &mut t).unwrap();
        assert!(matches!(&e[0], Ev::ToolStart { name, .. } if name == "Write"));
        let e = ollama_line(r#"{"message":{"content":""},"done":true,"done_reason":"stop","prompt_eval_count":10,"eval_count":3}"#, &mut i, &mut t).unwrap();
        assert_eq!(
            e[0],
            Ev::Done {
                finish: "tool_calls".into(),
                prompt_tokens: Some(10),
                completion_tokens: Some(3)
            }
        );
        assert!(ollama_line(
            r#"{"error":"model requires more system memory"}"#,
            &mut i,
            &mut t
        )
        .is_err());
    }

    #[test]
    fn anthropic_encoder_emits_valid_sequence() {
        let mut e = SseEncoder::new(ClientApi::Anthropic, "m");
        let mut s = e.encode(&Ev::Text("hi".into()));
        s += &e.encode(&Ev::ToolStart {
            index: 0,
            id: "call_ab".into(),
            name: "Write".into(),
        });
        s += &e.encode(&Ev::ToolArgs {
            index: 0,
            delta: "{}".into(),
        });
        s += &e.encode(&Ev::Done {
            finish: "tool_calls".into(),
            prompt_tokens: Some(1),
            completion_tokens: Some(2),
        });
        let order: Vec<&str> = s
            .lines()
            .filter_map(|l| l.strip_prefix("event: "))
            .collect();
        assert_eq!(
            order,
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_stop",
                "content_block_start",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop"
            ]
        );
        assert!(s.contains("toolu_ab") && s.contains("\"stop_reason\":\"tool_use\""));
    }

    #[test]
    fn heartbeat_cannot_inject_sse_fields() {
        let e = SseEncoder::new(ClientApi::Openai, "m");
        let h = e.heartbeat("x\n\ndata: {\"evil\":1}");
        assert_eq!(h.matches("\n\n").count(), 1);
        assert!(h.starts_with(": "));
    }

    #[test]
    fn rescue_only_offered_tools_with_object_args() {
        let offered = vec!["write_file".to_string()];
        let t = r#"{"type":"function","function":{"name":"write_file","parameters":{"path":"hello.txt","content":"hi"}}}"#;
        assert_eq!(rescue_tool_call(t, &offered).unwrap().0, "write_file");
        assert!(rescue_tool_call(
            "```json\n{\"name\":\"write_file\",\"arguments\":\"{\\\"a\\\":1}\"}\n```",
            &offered
        )
        .is_some());
        assert!(
            rescue_tool_call(r#"{"name":"rm_rf","arguments":{}}"#, &offered).is_none(),
            "not offered"
        );
        assert!(
            rescue_tool_call(r#"{"name":"write_file","arguments":[1]}"#, &offered).is_none(),
            "args must be an object"
        );
        assert!(
            rescue_tool_call("Sure! {\"name\":\"write_file\"}", &offered).is_none(),
            "prose around it"
        );
    }

    #[test]
    fn openai_chunks_accumulate_tool_args() {
        let mut ids = Default::default();
        let a = openai_chunk(r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{\"a\""}}]}}]}"#, &mut ids).unwrap();
        let b = openai_chunk(r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]},"finish_reason":"tool_calls"}]}"#, &mut ids).unwrap();
        let mut c = Collected::default();
        for e in a.iter().chain(b.iter()) {
            c.push(e);
        }
        assert_eq!(c.tools[0], ("c1".into(), "f".into(), "{\"a\":1}".into()));
        assert_eq!(c.to_anthropic("m")["content"][0]["input"]["a"], 1);
    }
}
