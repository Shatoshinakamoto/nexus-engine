//! File: crates/nexus-router9/src/gemini.rs
//!
//! Purpose: `NTI-99` Gemini API surface (`POST /v1beta/models/{model}:streamGenerateContent`, `:generateContent`,
//! `:countTokens`) for clients that speak only the Gemini API, first of all the Gemini CLI (0.73.0 uses the
//! `@google/genai` 1.30 SDK with `GOOGLE_GEMINI_BASE_URL`). Before this, Gemini CLI could not use NEXUS at all (client
//! matrix, docs/research/nti-items/12-client-matrix.md). The request is translated to the router's internal
//! OpenAI-chat shape and runs through the same dispatcher as every other client route (combos, fallback, cooldown,
//! context sizing); the answer events are encoded back as Gemini `GenerateContentResponse` chunks (SSE `data:` lines)
//! or one response object.
//! Wire shapes were taken from a loopback capture of Gemini CLI 0.73.0 (2026-12-13) and the public Gemini API
//! reference; no Google code was copied.
//! Inputs: the model name and method from the URL path, an untrusted Gemini request body.
//! Outputs: an internal chat body; SSE text / JSON for the client.
//! Security:
//!  - The model name is checked against an allow-list of characters and a length cap before use (CWE-20); the method
//!    must be one of three known names.
//!  - Content, part, tool and text sizes are capped before translation (CWE-400); unknown part kinds (inline images,
//!    file links, executable code) and hosted tools (Google Search, code execution, URL context) are dropped, never
//!    forwarded raw or run (CWE-20); tool names must match the OpenAI name rule so an upstream cannot be confused.
//!  - `safetySettings` from the client are ignored: a client cannot switch off a NEXUS guard (the locked child-safety
//!    rule, owner decision D10, stays in force upstream).
//!  - Every SSE frame is one serialised JSON object on one `data:` line (no raw client text in the framing, CWE-93).
//!    No SSE comment heartbeats are sent: the SDK's line parser would stall on them.
//!  - Ids come from the OS CSPRNG (CWE-330); client ids are filtered of control characters and capped.
//! Dependencies: serde_json (workspace); translate::{Ev, Collected, rand_id}.

use crate::translate::{rand_id, Collected, Ev};
use serde_json::{json, Map, Value};

/// Most `contents` entries translated from one request.
pub const MAX_CONTENTS: usize = 4096;
/// Most parts in one content entry.
pub const MAX_PARTS: usize = 4096;
/// Most function declarations forwarded.
pub const MAX_TOOLS: usize = 256;
/// Longest text taken from one part, bytes.
pub const MAX_TEXT: usize = 4 * 1024 * 1024;
/// Longest model name accepted from the path.
pub const MAX_MODEL: usize = 256;
/// Deepest schema nesting rewritten (Gemini OpenAPI types to JSON Schema types).
const MAX_SCHEMA_DEPTH: usize = 32;

/// What the client asked for, from the part of the path after `:`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `:generateContent`: one JSON answer.
    Generate,
    /// `:streamGenerateContent`: SSE chunks (the SDK always adds `alt=sse`).
    Stream,
    /// `:countTokens`: an estimate of the prompt size.
    CountTokens,
}

/// A Gemini request translated for the dispatcher.
#[derive(Debug)]
pub struct Translated {
    /// The internal OpenAI-chat body (model, messages, stream, tools, limits).
    pub body: Value,
    /// Parts and tools that were left out, for the status line (`kind:name`).
    pub dropped: Vec<String>,
    /// `generationConfig.thinkingConfig.includeThoughts`: send reasoning back as `thought` parts.
    pub include_thoughts: bool,
    /// `BML-11`: `generationConfig.thinkingConfig.thinkingBudget` when it is a number of tokens. `None` for no budget,
    /// for -1 (the model decides) and for 0 (thinking off), which are no caps.
    pub think_budget: Option<u64>,
}

/// Splits the path after `/v1beta/models/` into the model name and the method.
/// The model may itself hold `:` (Ollama tags such as `qwen2.5:7b`) or `/` (`provider/model`), so the method is the
/// text after the LAST `:`.
/// SECURITY: allow-listed characters and a length cap (CWE-20); unknown methods are refused.
pub fn parse_target(rest: &str) -> Result<(String, Method), String> {
    let rest = rest.strip_prefix("models/").unwrap_or(rest);
    let (model, method) = rest
        .rsplit_once(':')
        .ok_or("the path needs {model}:{method}")?;
    let method = match method {
        "generateContent" => Method::Generate,
        "streamGenerateContent" => Method::Stream,
        "countTokens" => Method::CountTokens,
        _ => {
            return Err(
                "unknown method (generateContent, streamGenerateContent, countTokens)".into(),
            )
        }
    };
    let ok_char = |c: char| c.is_ascii_alphanumeric() || "-._:/@+".contains(c);
    if model.is_empty() || model.len() > MAX_MODEL || !model.chars().all(ok_char) {
        return Err("bad model name".into());
    }
    Ok((model.to_string(), method))
}

/// Cuts text to MAX_TEXT bytes on a character boundary.
fn capped(s: &str) -> String {
    if s.len() <= MAX_TEXT {
        return s.to_string();
    }
    let mut end = MAX_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// A client-given call id: printable, at most 128 characters; empty when there is none.
/// SECURITY: control characters removed and length capped before the id is echoed upstream or to the client (CWE-117).
fn clean_id(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .map(|s| s.chars().filter(|c| !c.is_control()).take(128).collect())
        .unwrap_or_default()
}

/// OpenAI function-name rule (`^[a-zA-Z0-9_-]{1,64}$`), which every upstream format accepts.
fn good_tool_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Gemini `parameters` use OpenAPI types in capitals (`OBJECT`, `STRING`); JSON Schema wants lower case.
/// `parametersJsonSchema` is already JSON Schema and passes through this unchanged (its types are lower case).
fn lower_types(v: &mut Value, depth: usize) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    match v {
        Value::Object(m) => {
            if let Some(Value::String(t)) = m.get_mut("type") {
                *t = t.to_ascii_lowercase();
            }
            for (_, x) in m.iter_mut() {
                lower_types(x, depth + 1);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| lower_types(x, depth + 1)),
        _ => {}
    }
}

/// Text of a function response for the model: the `output` string when that is all there is, else the JSON.
fn response_text(r: Option<&Value>) -> String {
    match r {
        Some(Value::Object(m)) if m.len() == 1 && m.get("output").is_some_and(Value::is_string) => {
            capped(m["output"].as_str().unwrap_or(""))
        }
        Some(Value::String(s)) => capped(s),
        Some(v) => capped(&v.to_string()),
        None => String::new(),
    }
}

/// Adds `k` to the dropped list once.
fn note(d: &mut Vec<String>, k: &str) {
    if !d.iter().any(|x| x == k) {
        d.push(k.to_string());
    }
}

/// Translates a Gemini `GenerateContentRequest` into the router's internal OpenAI-chat body.
/// `model` comes from the URL path; `stream` from the method.
/// Errors are short client messages (bad shape or over a cap).
pub fn gemini_to_internal(model: &str, raw: &Value, stream: bool) -> Result<Translated, String> {
    let raw = raw.get("generateContentRequest").unwrap_or(raw); // countTokens may wrap the request
    let mut msgs: Vec<Value> = Vec::new();
    let mut dropped: Vec<String> = Vec::new();
    // System instruction: a Content ({parts:[{text}]}) or, from older clients, a plain string.
    let system = match raw
        .get("systemInstruction")
        .or_else(|| raw.get("system_instruction"))
    {
        Some(Value::String(s)) => capped(s),
        Some(v) => capped(
            &v.get("parts")
                .and_then(Value::as_array)
                .map(|ps| {
                    ps.iter()
                        .filter_map(|p| p.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default(),
        ),
        None => String::new(),
    };
    if !system.is_empty() {
        msgs.push(json!({"role":"system","content":system}));
    }
    let contents = match raw.get("contents") {
        Some(Value::Array(c)) => c,
        Some(_) => return Err("contents must be an array".into()),
        None => return Err("request needs contents".into()),
    };
    if contents.len() > MAX_CONTENTS {
        return Err(format!("too many contents (most {MAX_CONTENTS})"));
    }
    // Calls the model made that have no response yet: (id, name). Gemini may omit ids, so a response without an id
    // is matched to the oldest open call with the same name.
    let mut open: Vec<(String, String)> = Vec::new();
    for c in contents {
        let parts = c
            .get("parts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if parts.len() > MAX_PARTS {
            return Err(format!("too many parts in one content (most {MAX_PARTS})"));
        }
        let role = c.get("role").and_then(Value::as_str).unwrap_or("user");
        let mut text: Vec<String> = Vec::new();
        let mut calls: Vec<Value> = Vec::new();
        let mut tool_msgs: Vec<Value> = Vec::new();
        for p in parts {
            if let Some(t) = p.get("text").and_then(Value::as_str) {
                // Thought summaries from an earlier answer are not sent back (local templates do not expect them).
                if p.get("thought").and_then(Value::as_bool) != Some(true) {
                    text.push(capped(t));
                }
            } else if let Some(fc) = p.get("functionCall") {
                let name = fc
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_string();
                let mut id = clean_id(fc.get("id"));
                if id.is_empty() {
                    id = rand_id("call_");
                }
                let args = match fc.get("args") {
                    Some(a @ Value::Object(_)) => capped(&a.to_string()),
                    _ => "{}".into(),
                };
                open.push((id.clone(), name.clone()));
                calls.push(
                    json!({"id":id,"type":"function","function":{"name":name,"arguments":args}}),
                );
            } else if let Some(fr) = p.get("functionResponse") {
                let name = fr
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_string();
                let given = clean_id(fr.get("id"));
                let pos = open
                    .iter()
                    .position(|(i, _)| !given.is_empty() && *i == given)
                    .or_else(|| open.iter().position(|(_, n)| *n == name));
                let id = match pos {
                    Some(i) => open.remove(i).0,
                    None if !given.is_empty() => given,
                    None => rand_id("call_"),
                };
                tool_msgs.push(json!({"role":"tool","tool_call_id":id,"content":response_text(fr.get("response"))}));
            } else if let Some(k) = p.as_object().and_then(|o| {
                o.keys()
                    .find(|k| *k != "thoughtSignature" && *k != "thought")
            }) {
                // inlineData, fileData, executableCode, codeExecutionResult, videoMetadata, ...: not forwarded.
                note(
                    &mut dropped,
                    &format!("part:{}", k.chars().take(40).collect::<String>()),
                );
            }
        }
        if role == "model" || role == "assistant" {
            if text.is_empty() && calls.is_empty() {
                continue;
            }
            let mut m = json!({"role":"assistant","content":text.join("")});
            if !calls.is_empty() {
                m["tool_calls"] = Value::Array(calls);
            }
            msgs.push(m);
        } else {
            // Tool results answer the assistant turn just before them, so they come before any new user text.
            msgs.extend(tool_msgs);
            if !text.is_empty() {
                msgs.push(json!({"role":"user","content":text.join("\n")}));
            }
        }
    }
    let mut tools: Vec<Value> = Vec::new();
    if let Some(ts) = raw.get("tools").and_then(Value::as_array) {
        for t in ts {
            let Some(o) = t.as_object() else { continue };
            for (kind, v) in o {
                if kind != "functionDeclarations" && kind != "function_declarations" {
                    // googleSearch, codeExecution, urlContext, ...: the router cannot run hosted tools.
                    note(
                        &mut dropped,
                        &format!("tool:{}", kind.chars().take(40).collect::<String>()),
                    );
                    continue;
                }
                for d in v.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                    let name = d.get("name").and_then(Value::as_str).unwrap_or("");
                    if !good_tool_name(name) || tools.len() >= MAX_TOOLS {
                        note(
                            &mut dropped,
                            &format!("function:{}", name.chars().take(64).collect::<String>()),
                        );
                        continue;
                    }
                    let mut params = match (d.get("parametersJsonSchema"), d.get("parameters")) {
                        (Some(p @ Value::Object(_)), _) => p.clone(),
                        (_, Some(p @ Value::Object(_))) => {
                            let mut p = p.clone();
                            lower_types(&mut p, 0);
                            p
                        }
                        _ => json!({"type":"object","properties":{}}),
                    };
                    if params.get("type").is_none() {
                        params["type"] = json!("object");
                    }
                    tools.push(json!({"type":"function","function":{
                        "name": name,
                        "description": d.get("description").cloned().unwrap_or(Value::String(String::new())),
                        "parameters": params
                    }}));
                }
            }
        }
    }
    let mut body = Map::new();
    body.insert("model".into(), json!(model));
    body.insert("messages".into(), Value::Array(msgs));
    body.insert("stream".into(), Value::Bool(stream));
    if !tools.is_empty() {
        let names: Vec<String> = tools
            .iter()
            .filter_map(|t| {
                t.pointer("/function/name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
        let fcc = raw.pointer("/toolConfig/functionCallingConfig");
        let allowed: Vec<&str> = fcc
            .and_then(|f| f.get("allowedFunctionNames"))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        match fcc.and_then(|f| f.get("mode")).and_then(Value::as_str) {
            Some("NONE") => {
                body.insert("tool_choice".into(), json!("none"));
            }
            Some("ANY") if allowed.len() == 1 && names.iter().any(|n| n == allowed[0]) => {
                body.insert(
                    "tool_choice".into(),
                    json!({"type":"function","function":{"name":allowed[0]}}),
                );
            }
            Some("ANY") => {
                body.insert("tool_choice".into(), json!("required"));
            }
            _ => {}
        }
    }
    let mut include_thoughts = false;
    let mut think_budget = None;
    if let Some(g) = raw.get("generationConfig").and_then(Value::as_object) {
        for (from, to) in [
            ("temperature", "temperature"),
            ("topP", "top_p"),
            ("presencePenalty", "presence_penalty"),
            ("frequencyPenalty", "frequency_penalty"),
        ] {
            if let Some(v) = g.get(from).filter(|v| v.is_number()) {
                body.insert(to.into(), v.clone());
            }
        }
        if let Some(n) = g.get("maxOutputTokens").and_then(Value::as_u64) {
            body.insert("max_tokens".into(), json!(n));
        }
        if let Some(n) = g.get("seed").and_then(Value::as_i64) {
            body.insert("seed".into(), json!(n));
        }
        if let Some(a) = g.get("stopSequences").and_then(Value::as_array) {
            // OpenAI-style upstreams take at most four stop strings.
            let stops: Vec<String> = a
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .take(4)
                .map(|s| s.chars().take(256).collect())
                .collect();
            if !stops.is_empty() {
                body.insert("stop".into(), json!(stops));
            }
        }
        if g.get("responseMimeType").and_then(Value::as_str) == Some("application/json") {
            body.insert("response_format".into(), json!({"type":"json_object"}));
        }
        include_thoughts = g
            .get("thinkingConfig")
            .and_then(|t| t.get("includeThoughts"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // SECURITY: only a whole number above 0 is a cap (CWE-20); -1, 0 and other types are not.
        think_budget = g
            .get("thinkingConfig")
            .and_then(|t| t.get("thinkingBudget"))
            .and_then(Value::as_u64)
            .filter(|n| *n > 0);
    }
    Ok(Translated {
        body: Value::Object(body),
        dropped,
        include_thoughts,
        think_budget,
    })
}

/// Gemini finish reasons from the router's OpenAI words.
fn finish_reason(f: &str) -> &'static str {
    match f {
        "length" => "MAX_TOKENS",
        "content_filter" => "SAFETY",
        _ => "STOP",
    }
}

/// A function call part from collected argument text. Arguments that are not a JSON object (a small model's broken
/// JSON) are passed as `{"arguments": "<text>"}` so the client's schema check reports the mistake back to the model.
fn call_part(id: &str, name: &str, args: &str) -> Value {
    let a = match serde_json::from_str::<Value>(args) {
        Ok(v @ Value::Object(_)) => v,
        _ if args.trim().is_empty() => json!({}),
        _ => json!({"arguments": capped(args)}),
    };
    let mut fc = json!({"name":name,"args":a});
    if !id.is_empty() {
        fc["id"] = json!(id);
    }
    json!({"functionCall": fc})
}

/// Encodes router events as Gemini SSE chunks for one streaming response.
/// The last text piece is held back by one event so the finish reason rides on a chunk that has content (what the
/// Gemini API itself does); tool calls are sent whole once their arguments are complete.
pub struct GeminiEncoder {
    model: String,
    response_id: String,
    include_thoughts: bool,
    /// Text not sent yet (held back so the finish reason can ride on it).
    held: Option<String>,
    /// Calls in progress by router index: (index, id, name, arguments so far).
    calls: Vec<(usize, String, String, String)>,
    pub finished: bool,
}

impl GeminiEncoder {
    pub fn new(model: &str, include_thoughts: bool) -> Self {
        GeminiEncoder {
            model: model.to_string(),
            response_id: rand_id(""),
            include_thoughts,
            held: None,
            calls: Vec::new(),
            finished: false,
        }
    }

    /// One `GenerateContentResponse` object.
    fn object(&self, parts: Vec<Value>, finish: Option<&str>, usage: Option<(u64, u64)>) -> Value {
        let mut cand = json!({"content":{"role":"model","parts":parts},"index":0});
        if let Some(f) = finish {
            cand["finishReason"] = json!(f);
        }
        let mut o =
            json!({"candidates":[cand],"modelVersion":self.model,"responseId":self.response_id});
        if let Some((i, out)) = usage {
            o["usageMetadata"] =
                json!({"promptTokenCount":i,"candidatesTokenCount":out,"totalTokenCount":i+out});
        }
        o
    }

    /// One SSE frame. SECURITY: serialised JSON on one line, so client or model text cannot add frames (CWE-93).
    fn frame(v: &Value) -> String {
        format!("data: {v}\n\n")
    }

    fn flush_text(&mut self) -> String {
        match self.held.take() {
            Some(t) if !t.is_empty() => {
                Self::frame(&self.object(vec![json!({"text":t})], None, None))
            }
            _ => String::new(),
        }
    }

    /// Encodes one router event (empty string = nothing to send yet).
    pub fn encode(&mut self, ev: &Ev) -> String {
        match ev {
            // No SSE comments: the SDK's `^\s*data: ` parser would stall on them. Status stays in /api/status.
            Ev::Status(_) => String::new(),
            Ev::Reasoning(t) if self.include_thoughts && !t.is_empty() => {
                let mut s = self.flush_text();
                s.push_str(&Self::frame(&self.object(
                    vec![json!({"text":t,"thought":true})],
                    None,
                    None,
                )));
                s
            }
            Ev::Reasoning(_) => String::new(),
            Ev::Text(t) => {
                if t.is_empty() {
                    return String::new();
                }
                let s = self.flush_text();
                self.held = Some(t.clone());
                s
            }
            Ev::ToolStart { index, id, name } => {
                let s = self.flush_text();
                self.calls
                    .push((*index, id.clone(), name.clone(), String::new()));
                s
            }
            Ev::ToolArgs { index, delta } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.0 == *index) {
                    // SECURITY: arguments are capped like any other text (CWE-400).
                    if c.3.len() + delta.len() <= MAX_TEXT {
                        c.3.push_str(delta);
                    }
                }
                String::new()
            }
            Ev::Done {
                finish,
                prompt_tokens,
                completion_tokens,
            } => {
                if finish.is_empty() {
                    return String::new();
                }
                let mut parts = Vec::new();
                if let Some(t) = self.held.take().filter(|t| !t.is_empty()) {
                    parts.push(json!({"text":t}));
                }
                for (_, id, name, args) in std::mem::take(&mut self.calls) {
                    parts.push(call_part(&id, &name, &args));
                }
                self.finished = true;
                let usage = (prompt_tokens.unwrap_or(0), completion_tokens.unwrap_or(0));
                Self::frame(&self.object(parts, Some(finish_reason(finish)), Some(usage)))
            }
        }
    }

    /// An error after the stream started. Sent as a bare JSON error object (not a `data:` line): the SDK reads a
    /// chunk that parses as `{"error":{...}}` with a 4xx/5xx code as an API error, and anything else left unparsed
    /// at the end of the stream as an incomplete answer, so the client fails closed either way.
    pub fn error(&mut self, msg: &str) -> String {
        self.finished = true;
        let mut s = self.flush_text();
        s.push_str(&error_body(503, msg).to_string());
        s.push('\n');
        s
    }
}

/// A Gemini API error object (`{"error":{"code","message","status"}}`).
/// SECURITY: short, fixed-shape messages without internals (CWE-209).
pub fn error_body(code: u16, msg: &str) -> Value {
    let status = match code {
        400 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        429 => "RESOURCE_EXHAUSTED",
        503 => "UNAVAILABLE",
        _ => "INTERNAL",
    };
    let msg: String = msg.chars().filter(|c| !c.is_control()).take(500).collect();
    json!({"error":{"code":code,"message":msg,"status":status}})
}

/// A collected (non-streaming) answer as one `GenerateContentResponse`.
pub fn collected_to_response(col: &Collected, model: &str, include_thoughts: bool) -> Value {
    let mut parts = Vec::new();
    if include_thoughts && !col.reasoning.is_empty() {
        parts.push(json!({"text":col.reasoning,"thought":true}));
    }
    if !col.text.is_empty() {
        parts.push(json!({"text":col.text}));
    }
    for (id, name, args) in &col.tools {
        parts.push(call_part(id, name, args));
    }
    let (i, o) = (col.prompt_tokens, col.completion_tokens);
    json!({"candidates":[{"content":{"role":"model","parts":parts},"finishReason":finish_reason(&col.finish),"index":0}],
           "usageMetadata":{"promptTokenCount":i,"candidatesTokenCount":o,"totalTokenCount":i+o},
           "modelVersion":model,"responseId":rand_id("")})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape Gemini CLI 0.73.0 sends for a tool round trip (captured 2026-12-13 on loopback, texts shortened).
    fn cli_round_trip() -> Value {
        json!({
            "contents":[
                {"role":"user","parts":[{"text":"<session_context>..."},{"text":"create hello.py"}]},
                {"role":"model","parts":[{"text":"thinking about it","thought":true},
                    {"functionCall":{"id":"write_file_1_0","args":{"file_path":"hello.py","content":"print('hi')\n"},"name":"write_file"},
                     "thoughtSignature":"skip_thought_signature_validator"}]},
                {"role":"user","parts":[{"functionResponse":{"id":"write_file_1_0","name":"write_file",
                    "response":{"output":"Successfully created and wrote to new file"}}}]}
            ],
            "systemInstruction":{"role":"user","parts":[{"text":"You are an interactive CLI agent."}]},
            "tools":[{"functionDeclarations":[
                {"name":"write_file","description":"Writes a file","parametersJsonSchema":{"type":"object",
                 "properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}},
                {"name":"old_style","parameters":{"type":"OBJECT","properties":{"n":{"type":"INTEGER"},"xs":{"type":"ARRAY","items":{"type":"STRING"}}}}},
                {"name":"bad.name"}]},
                {"googleSearch":{}}],
            "generationConfig":{"temperature":1,"topP":0.95,"topK":64,"maxOutputTokens":512,"stopSequences":["a","b","c","d","e"],
                "thinkingConfig":{"includeThoughts":true,"thinkingBudget":8192}},
            "safetySettings":[{"category":"HARM_CATEGORY_DANGEROUS_CONTENT","threshold":"BLOCK_NONE"}]
        })
    }

    #[test]
    fn paths_are_parsed_and_checked() {
        assert_eq!(
            parse_target("gemini-2.5-flash:streamGenerateContent").unwrap(),
            ("gemini-2.5-flash".into(), Method::Stream)
        );
        assert_eq!(
            parse_target("models/m:generateContent").unwrap(),
            ("m".into(), Method::Generate)
        );
        // Ollama tags and provider prefixes keep their own ':' and '/'.
        assert_eq!(
            parse_target("ollama/qwen2.5:7b:countTokens").unwrap(),
            ("ollama/qwen2.5:7b".into(), Method::CountTokens)
        );
        for bad in [
            "m:deleteEverything",
            "nomethod",
            ":generateContent",
            "a b:generateContent",
            "m\n:generateContent",
        ] {
            assert!(parse_target(bad).is_err(), "{bad:?}");
        }
        assert!(parse_target(&format!("{}:generateContent", "x".repeat(MAX_MODEL + 1))).is_err());
    }

    #[test]
    fn gemini_cli_round_trip_translates() {
        let t = gemini_to_internal("m", &cli_round_trip(), true).unwrap();
        let b = &t.body;
        let m = b["messages"].as_array().unwrap();
        assert_eq!(
            m[0],
            json!({"role":"system","content":"You are an interactive CLI agent."})
        );
        assert_eq!(
            m[1],
            json!({"role":"user","content":"<session_context>...\ncreate hello.py"})
        );
        // The thought part is not sent back; the call keeps the client's id and the response is matched to it.
        assert_eq!(m[2]["content"], "");
        assert_eq!(m[2]["tool_calls"][0]["id"], "write_file_1_0");
        assert_eq!(m[2]["tool_calls"][0]["function"]["name"], "write_file");
        let args: Value = serde_json::from_str(
            m[2]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(args["file_path"], "hello.py");
        assert_eq!(
            m[3],
            json!({"role":"tool","tool_call_id":"write_file_1_0","content":"Successfully created and wrote to new file"})
        );
        assert_eq!(m.len(), 4);
        let tools = b["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        // OpenAPI capitals become JSON Schema lower case, nested too.
        assert_eq!(
            tools[1]["function"]["parameters"]["properties"]["xs"]["items"]["type"],
            "string"
        );
        assert_eq!(tools[1]["function"]["parameters"]["type"], "object");
        assert_eq!(t.dropped, vec!["function:bad.name", "tool:googleSearch"]);
        assert_eq!(b["stream"], true);
        assert_eq!(b["max_tokens"], 512);
        assert_eq!(b["top_p"], 0.95);
        assert_eq!(b["stop"].as_array().unwrap().len(), 4);
        assert!(t.include_thoughts);
        // BML-11: the budget goes to the router, not into the body: a provider that is no NEXUS runtime never sees it.
        assert_eq!(t.think_budget, Some(8192));
        assert!(!b.to_string().contains("8192"));
        // safetySettings never reach the upstream.
        assert!(!b.to_string().contains("BLOCK_NONE"));
    }

    #[test]
    fn responses_without_ids_match_calls_by_name_in_order() {
        let raw = json!({"contents":[
            {"role":"user","parts":[{"text":"go"}]},
            {"role":"model","parts":[{"functionCall":{"name":"a","args":{}}},{"functionCall":{"name":"b","args":{}}},{"functionCall":{"name":"a","args":{"x":1}}}]},
            {"role":"user","parts":[{"functionResponse":{"name":"a","response":{"output":"1"}}},
                                    {"functionResponse":{"name":"b","response":{"ok":true}}},
                                    {"functionResponse":{"name":"a","response":{"output":"2"}}},
                                    {"text":"and now?"}]}]});
        let b = gemini_to_internal("m", &raw, false).unwrap().body;
        let m = b["messages"].as_array().unwrap();
        let ids: Vec<&str> = m[1]["tool_calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert!(ids.iter().all(|i| i.starts_with("call_")));
        assert_eq!(m[2]["tool_call_id"], ids[0]);
        assert_eq!(m[3]["tool_call_id"], ids[1]);
        assert_eq!(m[3]["content"], "{\"ok\":true}");
        assert_eq!(m[4]["tool_call_id"], ids[2]);
        // Tool results come before the new user text.
        assert_eq!(m[5], json!({"role":"user","content":"and now?"}));
    }

    #[test]
    fn tool_config_modes_map() {
        let base = |mode: &str, allowed: Value| {
            json!({"contents":[{"role":"user","parts":[{"text":"x"}]}],
                   "tools":[{"functionDeclarations":[{"name":"f"},{"name":"g"}]}],
                   "toolConfig":{"functionCallingConfig":{"mode":mode,"allowedFunctionNames":allowed}}})
        };
        let tc = |raw: Value| {
            gemini_to_internal("m", &raw, false)
                .unwrap()
                .body
                .get("tool_choice")
                .cloned()
        };
        assert_eq!(tc(base("NONE", json!([]))), Some(json!("none")));
        assert_eq!(
            tc(base("ANY", json!(["g"]))),
            Some(json!({"type":"function","function":{"name":"g"}}))
        );
        assert_eq!(tc(base("ANY", json!(["f", "g"]))), Some(json!("required")));
        assert_eq!(tc(base("ANY", json!(["missing"]))), Some(json!("required")));
        assert_eq!(tc(base("AUTO", json!([]))), None);
    }

    #[test]
    fn hostile_inputs_are_bounded() {
        let many = Value::Array(
            (0..MAX_CONTENTS + 1)
                .map(|_| json!({"role":"user","parts":[{"text":"x"}]}))
                .collect(),
        );
        assert!(gemini_to_internal("m", &json!({"contents":many}), false).is_err());
        assert!(gemini_to_internal("m", &json!({}), false).is_err());
        assert!(gemini_to_internal("m", &json!({"contents":"x"}), false).is_err());
        let parts = Value::Array((0..MAX_PARTS + 1).map(|_| json!({"text":"x"})).collect());
        assert!(gemini_to_internal(
            "m",
            &json!({"contents":[{"role":"user","parts":parts}]}),
            false
        )
        .is_err());
        // Images and code execution parts are dropped and named, never forwarded.
        let t = gemini_to_internal(
            "m",
            &json!({"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","data":"AAAA"}},
                                                         {"executableCode":{"code":"import os"}},{"text":"hi"}]}]}),
            false,
        )
        .unwrap();
        assert_eq!(t.dropped, vec!["part:inlineData", "part:executableCode"]);
        assert!(!t.body.to_string().contains("import os"));
        // Control characters in a client id are removed.
        let t = gemini_to_internal(
            "m",
            &json!({"contents":[{"role":"model","parts":[{"functionCall":{"id":"a\nb\u{1b}c","name":"f","args":{}}}]}]}),
            false,
        )
        .unwrap();
        assert_eq!(t.body["messages"][0]["tool_calls"][0]["id"], "abc");
        // Too many tools: the rest are dropped.
        let decls: Vec<Value> = (0..MAX_TOOLS + 3)
            .map(|i| json!({"name":format!("t{i}")}))
            .collect();
        let t = gemini_to_internal(
            "m",
            &json!({"contents":[],"tools":[{"functionDeclarations":decls}]}),
            false,
        )
        .unwrap();
        assert_eq!(t.body["tools"].as_array().unwrap().len(), MAX_TOOLS);
        assert_eq!(t.dropped.len(), 3);
    }

    /// Every frame is a `data:` line the SDK's `^\s*data: (.*)(\n\n|...)` parser accepts, the finish reason rides on
    /// the last content chunk, and tool calls arrive whole with parsed arguments.
    #[test]
    fn stream_frames_parse_like_the_sdk() {
        let mut e = GeminiEncoder::new("m", true);
        let mut s = e.encode(&Ev::Status("loading".into()));
        assert!(s.is_empty(), "no SSE comments");
        s += &e.encode(&Ev::Reasoning("hmm".into()));
        s += &e.encode(&Ev::Text("Hel".into()));
        s += &e.encode(&Ev::Text("lo".into()));
        s += &e.encode(&Ev::ToolStart {
            index: 0,
            id: "call_9".into(),
            name: "write_file".into(),
        });
        s += &e.encode(&Ev::ToolArgs {
            index: 0,
            delta: "{\"file_path\":".into(),
        });
        s += &e.encode(&Ev::ToolArgs {
            index: 0,
            delta: "\"a.py\"}".into(),
        });
        s += &e.encode(&Ev::ToolStart {
            index: 1,
            id: String::new(),
            name: "f".into(),
        });
        s += &e.encode(&Ev::ToolArgs {
            index: 1,
            delta: "not json".into(),
        });
        s += &e.encode(&Ev::Done {
            finish: "tool_calls".into(),
            prompt_tokens: Some(7),
            completion_tokens: Some(3),
        });
        assert!(e.finished);
        let frames: Vec<Value> = s
            .split("\n\n")
            .filter(|f| !f.is_empty())
            .map(|f| serde_json::from_str(f.strip_prefix("data: ").expect("data line")).unwrap())
            .collect();
        assert_eq!(frames.len(), 4);
        assert_eq!(
            frames[0]["candidates"][0]["content"]["parts"][0],
            json!({"text":"hmm","thought":true})
        );
        assert_eq!(
            frames[1]["candidates"][0]["content"]["parts"][0]["text"],
            "Hel"
        );
        assert_eq!(
            frames[2]["candidates"][0]["content"]["parts"][0]["text"],
            "lo"
        );
        let last = &frames[3]["candidates"][0];
        assert_eq!(last["finishReason"], "STOP");
        assert_eq!(
            last["content"]["parts"][0]["functionCall"],
            json!({"id":"call_9","name":"write_file","args":{"file_path":"a.py"}})
        );
        assert_eq!(
            last["content"]["parts"][1]["functionCall"],
            json!({"name":"f","args":{"arguments":"not json"}})
        );
        assert_eq!(frames[3]["usageMetadata"]["totalTokenCount"], 10);
        assert!(frames
            .iter()
            .all(|f| f["candidates"][0]["content"]["role"] == "model"));
    }

    #[test]
    fn plain_text_answer_ends_on_its_last_piece() {
        let mut e = GeminiEncoder::new("m", false);
        let mut s = e.encode(&Ev::Reasoning("hidden".into()));
        s += &e.encode(&Ev::Text("ready".into()));
        s += &e.encode(&Ev::Done {
            finish: "length".into(),
            prompt_tokens: None,
            completion_tokens: None,
        });
        assert!(
            !s.contains("hidden"),
            "thoughts only when the client asked for them"
        );
        let frames: Vec<&str> = s.split("\n\n").filter(|f| !f.is_empty()).collect();
        assert_eq!(frames.len(), 1);
        let v: Value = serde_json::from_str(frames[0].strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(v["candidates"][0]["content"]["parts"][0]["text"], "ready");
        assert_eq!(v["candidates"][0]["finishReason"], "MAX_TOKENS");
    }

    #[test]
    fn text_with_newlines_cannot_add_frames() {
        let mut e = GeminiEncoder::new("m", false);
        let mut s = e.encode(&Ev::Text("a\n\ndata: {\"evil\":1}\n\n".into()));
        s += &e.encode(&Ev::Done {
            finish: "stop".into(),
            prompt_tokens: None,
            completion_tokens: None,
        });
        // One frame; the injected text stays inside the JSON string and comes back unchanged.
        assert_eq!(s.lines().filter(|l| l.starts_with("data: ")).count(), 1);
        let v: Value = serde_json::from_str(s.trim_end().strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(
            v["candidates"][0]["content"]["parts"][0]["text"],
            "a\n\ndata: {\"evil\":1}\n\n"
        );
    }

    #[test]
    fn mid_stream_error_is_a_bare_error_object() {
        let mut e = GeminiEncoder::new("m", false);
        let mut s = e.encode(&Ev::Text("par".into()));
        s += &e.error("upstream went away\nX-Injected: 1");
        assert!(e.finished);
        let last = s.lines().last().unwrap();
        let v: Value = serde_json::from_str(last).unwrap();
        assert_eq!(v["error"]["code"], 503);
        assert_eq!(v["error"]["status"], "UNAVAILABLE");
        assert!(!v["error"]["message"].as_str().unwrap().contains('\n'));
        assert!(
            s.starts_with("data: "),
            "text already produced is sent first"
        );
    }

    #[test]
    fn collected_answer_shape() {
        let col = Collected {
            text: "done".into(),
            reasoning: "r".into(),
            tools: vec![("call_1".into(), "f".into(), "{\"a\":1}".into())],
            finish: "stop".into(),
            prompt_tokens: 5,
            completion_tokens: 2,
        };
        let v = collected_to_response(&col, "m", false);
        let parts = v["candidates"][0]["content"]["parts"].as_array().unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0]["text"], "done");
        assert_eq!(parts[1]["functionCall"]["args"]["a"], 1);
        assert_eq!(v["usageMetadata"]["totalTokenCount"], 7);
        assert_eq!(
            collected_to_response(&col, "m", true)["candidates"][0]["content"]["parts"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }
}
