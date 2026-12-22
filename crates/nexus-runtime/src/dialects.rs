//! `UNX-API-10`: optional dialect adapters (page 07 `BR-32`; `PAR-B3`,
//! `PAR-B4`, and the image-UI dialects `J1`).
//!
//! Security: NIST SP 800-53 CM-7, SI-10, CWE-20, CWE-400 (off by default, fail-closed field/param validation).
//!
//! The runtime natively speaks the Ollama dialect and the stated OpenAI
//! subset (`UNX-API-13` owns the mapping tables). The dialect adapters are
//! **optional** translations in front of those surfaces, each carried by
//! this module as a pure request/response translation with a
//! compatibility test per adapter (the row's done-when):
//!
//! - `anthropic-messages` (`PAR-B3`): Anthropic `/v1/messages` -> the
//!   neutral chat body, and a neutral chat answer back into an Anthropic
//!   `message` object (`content` blocks, `stop_reason`, `usage` in
//!   input/output tokens).
//! - `responses` (`PAR-B4`): the OpenAI Responses-style `input`/`output`
//!   items -> the neutral chat body, and back.
//! - `image-ui-txt2img` (page 06 `J1`, the AUTOMATIC1111 pattern):
//!   `/sdapi/v1/txt2img` -> the neutral `text-to-image` parameters of the
//!   generation registry (`UNX-API-13`).
//!
//! Every adapter is off by default and must be enabled by name
//! (`POST /v1/nexus/dialects`); a disabled dialect answers a refusal, never
//! a silently translated request. Fields a dialect carries that the neutral
//! subset does not are refused or recorded as notes with named reasons -
//! nothing is dropped silently. Translation is pure: no decode, no model,
//! no network. Where the neutral path needs the engine, the honest decode
//! refusal of the underlying route stands.

use serde_json::{json, Value};

/// One declared adapter.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DialectAdapter {
    /// Stable id used to enable it.
    pub id: &'static str,
    /// The dialect it speaks.
    pub dialect: &'static str,
    /// The page-07 parity row it satisfies.
    pub parity: &'static str,
    /// The route it mounts when enabled.
    pub route: &'static str,
    /// The honest status of the translation.
    pub status: &'static str,
}

/// The declared adapters, in parity-row order.
pub fn adapters() -> &'static [DialectAdapter] {
    static ADAPTERS: &[DialectAdapter] = &[
        DialectAdapter {
            id: "anthropic-messages",
            dialect: "Anthropic /v1/messages",
            parity: "PAR-B3",
            route: "POST /v1/messages",
            status: "translation implemented; decode rides the neutral chat surface",
        },
        DialectAdapter {
            id: "responses",
            dialect: "OpenAI Responses-style input/output",
            parity: "PAR-B4",
            route: "POST /v1/responses",
            status: "translation implemented; decode rides the neutral chat surface",
        },
        DialectAdapter {
            id: "image-ui-txt2img",
            dialect: "AUTOMATIC1111 txt2img parameters",
            parity: "J1",
            route: "POST /sdapi/v1/txt2img",
            status: "translation implemented; decode waits on the declared image backend (UNX-D6)",
        },
        // CAP-560 polyglot gateway (fourth mode Domain XIV, 2026-12-08): both off by default like the rest.
        DialectAdapter {
            id: "openai-assistants",
            dialect: "OpenAI Assistants (assistants, threads, messages, runs)",
            parity: "CAP-560",
            route: "POST /v1/assistants, /v1/threads/*",
            status: "synchronous runs implemented; decode rides the neutral chat surface; no file search or code tools",
        },
        DialectAdapter {
            id: "mcp-server",
            dialect: "Model Context Protocol server (JSON-RPC 2.0 over HTTP POST)",
            parity: "CAP-560",
            route: "POST /mcp",
            status: "initialize, ping, tools/list and tools/call (nexus_chat, nexus_models); no SSE sessions",
        },
    ];
    ADAPTERS
}

/// True when the id names a declared adapter.
pub fn is_declared(id: &str) -> bool {
    adapters().iter().any(|a| a.id == id)
}

// =============================================================================
// 1. Anthropic /v1/messages (`PAR-B3`)
// =============================================================================

/// BML-11: the thinking budget of an Anthropic request, `"thinking": {"type": "enabled", "budget_tokens": n}`.
///
/// `Ok(None)` when the request sets no budget: no `thinking`, another type (`disabled`, `adaptive`), or `enabled`
/// without `budget_tokens`. The runtime uses the budget as a thinking cap when the model has a thinking block
/// (`crate::server::OpenAiChatRequest`), so a model that reasons in circles still gives an answer.
///
/// # Errors
/// A named refusal when `budget_tokens` is not a whole number above 0 (CWE-20). The caller's value is not repeated.
pub fn anthropic_think_budget(body: &Value) -> Result<Option<usize>, String> {
    let thinking = body.get("thinking").unwrap_or(&Value::Null);
    if thinking.get("type").and_then(Value::as_str) != Some("enabled") {
        return Ok(None);
    }
    match thinking.get("budget_tokens") {
        None | Some(Value::Null) => Ok(None),
        Some(n) => match n.as_u64() {
            // A number that does not fit is more than any reply can use; the server lowers it to its own limit.
            Some(n) if n > 0 => Ok(Some(usize::try_from(n).unwrap_or(usize::MAX))),
            _ => Err("thinking.budget_tokens-must-be-a-whole-number-above-0".to_string()),
        },
    }
}

/// Translates an Anthropic messages request into the neutral chat body.
/// Returns the body plus the notes (fields translated or ignored, named).
/// Refusals are named, never silent.
pub fn translate_anthropic_messages(body: &Value) -> Result<(Value, Vec<String>), String> {
    if !body.is_object() {
        return Err("request-must-be-an-object".to_string());
    }
    let mut notes: Vec<String> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();

    // `system` (string or blocks) becomes a system message.
    if let Some(system) = body.get("system") {
        let text = match system {
            Value::String(s) => s.clone(),
            Value::Array(blocks) => {
                let mut parts: Vec<String> = Vec::new();
                for b in blocks {
                    match b.get("text").and_then(Value::as_str) {
                        Some(t) => parts.push(t.to_string()),
                        None => return Err("system-block-without-text".to_string()),
                    }
                }
                parts.join("\n")
            }
            _ => return Err("system-must-be-string-or-blocks".to_string()),
        };
        messages.push(json!({ "role": "system", "content": text }));
        notes.push("system:translated-to-system-message".to_string());
    }

    let raw_messages = body
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("messages-required")?;
    if raw_messages.is_empty() {
        return Err("messages-empty".to_string());
    }
    if raw_messages.len() > MAX_DIALECT_ITEMS {
        // SECURITY: bounded item count (CWE-400); the body itself is capped by the route's size limit.
        return Err(format!("too-many-messages:max-{MAX_DIALECT_ITEMS}"));
    }
    for m in raw_messages {
        let role = m
            .get("role")
            .and_then(Value::as_str)
            .ok_or("message-role-required")?;
        if role == "system" {
            // NTI-100: Claude Code also sends `system` turns inside `messages`. Leading ones join the system
            // message; a later one is passed as a marked user turn (small models' templates expect one system turn
            // at the start).
            let text = block_text(m.get("content").unwrap_or(&Value::Null))?;
            push_system_text(&mut messages, &text);
            push_note(&mut notes, "system-turn:mapped");
            continue;
        }
        if role != "user" && role != "assistant" {
            return Err(format!("message-role-unsupported:{}", note_token(role)));
        }
        let content = m.get("content").ok_or("message-content-required")?;
        match content {
            Value::String(text) => {
                messages.push(json!({ "role": role, "content": text }));
            }
            Value::Array(blocks) => {
                let mut parts: Vec<Value> = Vec::new();
                // NTI-100: tool turns. An assistant's `tool_use` blocks become one assistant message with
                // OpenAI `tool_calls`; a user's `tool_result` blocks become `tool` messages placed BEFORE the
                // user's own text (the order chat templates expect after a tool call).
                let mut calls: Vec<Value> = Vec::new();
                for block in blocks {
                    let btype = block
                        .get("type")
                        .and_then(Value::as_str)
                        .ok_or("content-block-type-required")?;
                    match btype {
                        "text" => {
                            let text = block
                                .get("text")
                                .and_then(Value::as_str)
                                .ok_or("text-block-without-text")?;
                            parts.push(json!({ "type": "text", "text": text }));
                        }
                        "image" => {
                            let source = block.get("source").ok_or("image-block-without-source")?;
                            let stype = source
                                .get("type")
                                .and_then(Value::as_str)
                                .ok_or("image-source-type-required")?;
                            if stype != "base64" {
                                // Only inline base64 crosses; URL sources are
                                // refused (the media rules never fetch).
                                return Err("image-source-type-unsupported:url".to_string());
                            }
                            let media = source
                                .get("media_type")
                                .and_then(Value::as_str)
                                .ok_or("image-media-type-required")?;
                            let data = source
                                .get("data")
                                .and_then(Value::as_str)
                                .ok_or("image-data-required")?;
                            parts.push(json!({
                                "type": "image_url",
                                "image_url": { "url": format!("data:{media};base64,{data}") }
                            }));
                            notes.push("image:base64-as-data-url".to_string());
                        }
                        "tool_use" => {
                            if role != "assistant" {
                                return Err("tool_use-block-outside-assistant-turn".to_string());
                            }
                            let id = block
                                .get("id")
                                .and_then(Value::as_str)
                                .ok_or("tool_use-without-id")?;
                            let name = block
                                .get("name")
                                .and_then(Value::as_str)
                                .ok_or("tool_use-without-name")?;
                            let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                            calls.push(json!({
                                "id": id, "type": "function",
                                "function": { "name": name, "arguments": input.to_string() }
                            }));
                        }
                        "tool_result" => {
                            if role != "user" {
                                return Err("tool_result-block-outside-user-turn".to_string());
                            }
                            let id = block
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .ok_or("tool_result-without-tool_use_id")?;
                            let mut text =
                                block_text(block.get("content").unwrap_or(&Value::Null))?;
                            if block.get("is_error").and_then(Value::as_bool) == Some(true) {
                                text = format!("[tool error] {text}");
                            }
                            messages.push(
                                json!({ "role": "tool", "tool_call_id": id, "content": text }),
                            );
                        }
                        // Thinking from an earlier turn carries a provider-bound signature; a local model cannot
                        // use it, so it is left out and named.
                        "thinking" | "redacted_thinking" => {
                            push_note(&mut notes, "thinking-block:ignored");
                        }
                        other => return Err(format!("content-block-unsupported:{other}")),
                    }
                }
                if role == "assistant" {
                    let text: String = parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let mut msg = json!({ "role": "assistant", "content": text });
                    if !calls.is_empty() {
                        msg["tool_calls"] = Value::Array(calls);
                        push_note(&mut notes, "tool_use:mapped-to-tool_calls");
                    }
                    messages.push(msg);
                } else if !parts.is_empty() {
                    messages.push(json!({ "role": role, "content": parts }));
                }
            }
            _ => return Err("message-content-must-be-string-or-blocks".to_string()),
        }
    }

    let max_tokens = body
        .get("max_tokens")
        .and_then(Value::as_u64)
        .ok_or("max_tokens-required")?;
    let mut neutral = json!({
        "messages": messages,
        "max_tokens": max_tokens,
    });
    let obj = neutral.as_object_mut().expect("just built");
    if let Some(t) = body.get("temperature").and_then(Value::as_f64) {
        obj.insert("temperature".into(), json!(t));
    }
    if let Some(t) = body.get("top_p").and_then(Value::as_f64) {
        obj.insert("top_p".into(), json!(t));
    }
    if let Some(t) = body.get("top_k").and_then(Value::as_u64) {
        obj.insert("top_k".into(), json!(t));
        notes.push("top_k:mapped".to_string());
    }
    if let Some(stops) = body.get("stop_sequences").and_then(Value::as_array) {
        obj.insert("stop".into(), Value::Array(stops.clone()));
        notes.push("stop_sequences:mapped-to-stop".to_string());
    }
    if let Some(model) = body.get("model").and_then(Value::as_str) {
        obj.insert("model".into(), json!(model));
    }
    if let Some(stream) = body.get("stream").and_then(Value::as_bool) {
        obj.insert("stream".into(), json!(stream));
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        // NTI-100: custom (client-run) tools map to OpenAI function tools; the runtime's own tool-call parser
        // (`tool_calls.rs`, which validates names and schemas) handles them from here. Anthropic server tools
        // (`web_search_*`, `bash_*`, ...) need Anthropic's servers: left out and named, never faked.
        if tools.len() > MAX_DIALECT_TOOLS {
            return Err(format!("too-many-tools:max-{MAX_DIALECT_TOOLS}"));
        }
        let mut mapped: Vec<Value> = Vec::new();
        for t in tools {
            let kind = t.get("type").and_then(Value::as_str);
            match (kind, t.get("name").and_then(Value::as_str)) {
                (None | Some("custom"), Some(name)) => mapped.push(json!({
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": t.get("description").cloned().unwrap_or(json!("")),
                        "parameters": t.get("input_schema").cloned().unwrap_or(json!({ "type": "object" })),
                    }
                })),
                (Some(k), _) => push_note(&mut notes, &format!("server-tool:ignored:{}", note_token(k))),
                (None, None) => return Err("tool-without-name".to_string()),
            }
        }
        if !mapped.is_empty() {
            obj.insert("tools".into(), Value::Array(mapped));
            if let Some(tc) = body.get("tool_choice") {
                let choice = match tc.get("type").and_then(Value::as_str) {
                    Some("auto") | None => json!("auto"),
                    Some("any") => json!("required"),
                    Some("none") => json!("none"),
                    Some("tool") => json!({ "type": "function", "function": {
                        "name": tc.get("name").and_then(Value::as_str).ok_or("tool_choice-tool-without-name")? } }),
                    Some(other) => {
                        return Err(format!("tool_choice-unsupported:{}", note_token(other)))
                    }
                };
                obj.insert("tool_choice".into(), choice);
            }
        }
    } else if body.get("tool_choice").is_some() {
        return Err("tool_choice-without-tools".to_string());
    }
    if body.get("metadata").is_some() {
        notes.push("metadata:ignored".to_string());
    }
    // BML-11: a thinking budget is used, everything else in `thinking` is not. This function does not know the model, so
    // the note names the condition; the reply carries `nexus_think` when the budget was used.
    match anthropic_think_budget(body)? {
        Some(_) => push_note(
            &mut notes,
            "thinking.budget_tokens:caps-thinking-if-the-model-has-a-thinking-block",
        ),
        None if body.get("thinking").is_some() => push_note(&mut notes, "thinking:ignored"),
        None => {}
    }
    for ignored in ["context_management", "output_config"] {
        if body.get(ignored).is_some() {
            push_note(&mut notes, &format!("{ignored}:ignored"));
        }
    }
    Ok((neutral, notes))
}

/// NTI-100: most messages one dialect request may carry (CWE-400).
pub const MAX_DIALECT_ITEMS: usize = 4096;
/// NTI-100: most tools one dialect request may declare (CWE-400).
pub const MAX_DIALECT_TOOLS: usize = 256;

/// Adds system text: joined into the leading system message while only system turns came before, otherwise a
/// user turn marked `[instructions]`.
fn push_system_text(messages: &mut Vec<Value>, text: &str) {
    if messages.iter().all(|m| m["role"] == "system") {
        match messages.first_mut() {
            Some(first) => {
                let joined = format!("{}\n\n{}", first["content"].as_str().unwrap_or(""), text);
                first["content"] = Value::String(joined);
            }
            None => messages.push(json!({ "role": "system", "content": text })),
        }
    } else {
        messages.push(json!({ "role": "user", "content": format!("[instructions]\n{text}") }));
    }
}

/// Adds a note once (tool-heavy conversations would otherwise repeat the same note per turn).
fn push_note(notes: &mut Vec<String>, note: &str) {
    if !notes.iter().any(|n| n == note) {
        notes.push(note.to_string());
    }
}

/// A client-supplied word made safe for a note: printable ASCII letters, digits, `_`, `-`, `.`, at most 40.
/// SECURITY: notes are echoed in responses and logs; this keeps them to one short plain token (CWE-117).
fn note_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(40)
        .collect()
}

/// Text of an Anthropic `tool_result` content (a string or text blocks). Images inside a tool result are refused
/// by name (the neutral `tool` message is text only).
fn block_text(v: &Value) -> Result<String, String> {
    match v {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Array(blocks) => {
            let mut out: Vec<&str> = Vec::new();
            for b in blocks {
                match b.get("type").and_then(Value::as_str) {
                    Some("text") => out.push(b.get("text").and_then(Value::as_str).unwrap_or("")),
                    Some(other) => {
                        return Err(format!(
                            "tool_result-block-unsupported:{}",
                            note_token(other)
                        ))
                    }
                    None => return Err("tool_result-block-type-required".to_string()),
                }
            }
            Ok(out.join("\n"))
        }
        _ => Err("tool_result-content-must-be-string-or-blocks".to_string()),
    }
}

/// Maps a neutral chat answer into the Anthropic `message` object shape.
pub fn chat_to_anthropic_message(resp: &Value, model: &str) -> Value {
    let mut content: Vec<Value> = Vec::new();
    let mut stop_reason = "end_turn";
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    if let Some(choice) = resp
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        if let Some(message) = choice.get("message") {
            if let Some(text) = message.get("content").and_then(Value::as_str) {
                if !text.is_empty() {
                    content.push(json!({ "type": "text", "text": text }));
                }
            }
            if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
                // NTI-100: each OpenAI tool call becomes an Anthropic `tool_use` block. Arguments that are not a
                // JSON object (a small model's slip) are passed as `{"input": "<text>"}` rather than dropped.
                for c in calls {
                    let raw = c
                        .pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .unwrap_or("{}");
                    let input = match serde_json::from_str::<Value>(raw) {
                        Ok(v @ Value::Object(_)) => v,
                        _ => json!({ "input": raw }),
                    };
                    let id = c.get("id").and_then(Value::as_str).unwrap_or("call_0");
                    let id = if id.starts_with("toolu_") {
                        id.to_string()
                    } else {
                        format!("toolu_{}", note_token(id.trim_start_matches("call_")))
                    };
                    content.push(json!({
                        "type": "tool_use", "id": id,
                        "name": c.pointer("/function/name").cloned().unwrap_or(json!("tool")),
                        "input": input,
                    }));
                }
                if !calls.is_empty() {
                    stop_reason = "tool_use";
                }
            }
        }
        match choice.get("finish_reason").and_then(Value::as_str) {
            Some("length") => stop_reason = "max_tokens",
            Some("stop") | Some(_) => {}
            None => {}
        }
    }
    if let Some(usage) = resp.get("usage") {
        input_tokens = usage
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        output_tokens = usage
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    }
    if content.is_empty() {
        content.push(json!({ "type": "text", "text": "" }));
    }
    json!({
        "id": resp.get("id").cloned().unwrap_or(json!("msg-unknown")),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": Value::Null,
        "usage": { "input_tokens": input_tokens, "output_tokens": output_tokens },
    })
}

/// The Anthropic error envelope.
pub fn anthropic_error(kind: &str, message: &str) -> Value {
    json!({
        "type": "error",
        "error": { "type": kind, "message": message },
    })
}

// =============================================================================
// 2. Responses-style input/output (`PAR-B4`)
// =============================================================================

/// Translates a Responses-style request into the neutral chat body.
pub fn translate_responses(body: &Value) -> Result<(Value, Vec<String>), String> {
    if !body.is_object() {
        return Err("request-must-be-an-object".to_string());
    }
    let mut notes: Vec<String> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    if let Some(instructions) = body.get("instructions").and_then(Value::as_str) {
        messages.push(json!({ "role": "system", "content": instructions }));
        notes.push("instructions:translated-to-system-message".to_string());
    }
    let input = body.get("input").ok_or("input-required")?;
    match input {
        Value::String(text) => {
            messages.push(json!({ "role": "user", "content": text }));
        }
        Value::Array(items) => {
            if items.len() > MAX_DIALECT_ITEMS {
                // SECURITY: bounded item count (CWE-400).
                return Err(format!("too-many-input-items:max-{MAX_DIALECT_ITEMS}"));
            }
            for item in items {
                // NTI-100: Codex-style item lists: messages (with `developer` instructions), function calls and
                // their outputs. Reasoning items are provider-encrypted and left out by name.
                let kind = item
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("message");
                match kind {
                    "message" => {}
                    "function_call" => {
                        let call_id = item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .ok_or("function_call-without-call_id")?;
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .ok_or("function_call-without-name")?;
                        let args = item
                            .get("arguments")
                            .and_then(Value::as_str)
                            .unwrap_or("{}");
                        let call = json!({ "id": call_id, "type": "function",
                                           "function": { "name": name, "arguments": args } });
                        // Consecutive calls belong to one assistant turn.
                        match messages.last_mut() {
                            Some(m) if m["role"] == "assistant" => {
                                match m.get_mut("tool_calls").and_then(Value::as_array_mut) {
                                    Some(calls) => calls.push(call),
                                    None => m["tool_calls"] = json!([call]),
                                }
                            }
                            _ => messages.push(
                                json!({ "role": "assistant", "content": "", "tool_calls": [call] }),
                            ),
                        }
                        push_note(&mut notes, "function_call:mapped-to-tool_calls");
                        continue;
                    }
                    "function_call_output" => {
                        let call_id = item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .ok_or("function_call_output-without-call_id")?;
                        let out = match item.get("output") {
                            Some(Value::String(t)) => t.clone(),
                            Some(v @ Value::Array(_)) => responses_parts_text(v)?,
                            _ => return Err("function_call_output-without-output".to_string()),
                        };
                        messages.push(
                            json!({ "role": "tool", "tool_call_id": call_id, "content": out }),
                        );
                        continue;
                    }
                    "reasoning" => {
                        push_note(&mut notes, "reasoning-item:ignored");
                        continue;
                    }
                    other => {
                        return Err(format!("input-item-type-unsupported:{}", note_token(other)))
                    }
                }
                let raw_role = item
                    .get("role")
                    .and_then(Value::as_str)
                    .ok_or("input-item-role-required")?;
                // NTI-100: `developer` is OpenAI's newer name for system instructions. A leading one joins the
                // system message; a later one is passed as a marked user turn, because small local models'
                // chat templates expect a single system turn at the start.
                let role = match raw_role {
                    "user" | "assistant" | "system" => raw_role,
                    "developer" => {
                        push_note(&mut notes, "developer:mapped-to-system");
                        "system"
                    }
                    other => {
                        return Err(format!("input-item-role-unsupported:{}", note_token(other)))
                    }
                };
                let content_value = match item.get("content") {
                    Some(Value::String(text)) => Value::String(text.clone()),
                    Some(Value::Array(parts)) => {
                        let mut out_parts: Vec<Value> = Vec::new();
                        for part in parts {
                            let ptype = part
                                .get("type")
                                .and_then(Value::as_str)
                                .ok_or("input-part-type-required")?;
                            match ptype {
                                // `output_text` is the assistant's own earlier answer replayed as history.
                                "input_text" | "output_text" => {
                                    let text = part
                                        .get("text")
                                        .and_then(Value::as_str)
                                        .ok_or("input-text-part-without-text")?;
                                    out_parts.push(json!({ "type": "text", "text": text }));
                                }
                                "input_image" => {
                                    let url = part
                                        .get("image_url")
                                        .and_then(Value::as_str)
                                        .ok_or("input-image-part-without-url")?;
                                    if !url.starts_with("data:") {
                                        return Err(
                                            "input-image-url-unsupported:remote".to_string()
                                        );
                                    }
                                    out_parts.push(
                                        json!({ "type": "image_url", "image_url": { "url": url } }),
                                    );
                                    notes.push("image:data-url-passthrough".to_string());
                                }
                                other => return Err(format!("input-part-unsupported:{other}")),
                            }
                        }
                        Value::Array(out_parts)
                    }
                    _ => return Err("input-item-content-required".to_string()),
                };
                if role == "system" {
                    let text = match &content_value {
                        Value::String(t) => t.clone(),
                        v => converted_parts_text(v)?,
                    };
                    if messages.iter().all(|m| m["role"] == "system") {
                        match messages.first_mut() {
                            Some(first) => {
                                let joined = format!(
                                    "{}\n\n{}",
                                    first["content"].as_str().unwrap_or(""),
                                    text
                                );
                                first["content"] = Value::String(joined);
                            }
                            None => messages.push(json!({ "role": "system", "content": text })),
                        }
                    } else {
                        messages.push(
                            json!({ "role": "user", "content": format!("[instructions]\n{text}") }),
                        );
                    }
                } else if role == "assistant" {
                    // Assistant history is plain text in the neutral chat (tool calls ride `tool_calls`).
                    let text = match &content_value {
                        Value::String(t) => t.clone(),
                        v => converted_parts_text(v)?,
                    };
                    messages.push(json!({ "role": "assistant", "content": text }));
                } else {
                    messages.push(json!({ "role": role, "content": content_value }));
                }
            }
        }
        _ => return Err("input-must-be-string-or-items".to_string()),
    }
    let mut neutral = json!({ "messages": messages });
    let obj = neutral.as_object_mut().expect("just built");
    if let Some(m) = body.get("max_output_tokens").and_then(Value::as_u64) {
        obj.insert("max_tokens".into(), json!(m));
        notes.push("max_output_tokens:mapped-to-max_tokens".to_string());
    }
    for (from, to) in [("temperature", "temperature"), ("top_p", "top_p")] {
        if let Some(v) = body.get(from) {
            obj.insert(to.into(), v.clone());
        }
    }
    if let Some(model) = body.get("model").and_then(Value::as_str) {
        obj.insert("model".into(), json!(model));
    }
    if let Some(stream) = body.get("stream").and_then(Value::as_bool) {
        obj.insert("stream".into(), json!(stream));
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        // NTI-100: function tools map to OpenAI chat tools; built-in tools (web_search, local_shell, custom
        // free-form ...) need the vendor's servers or grammar and are left out by name.
        if tools.len() > MAX_DIALECT_TOOLS {
            return Err(format!("too-many-tools:max-{MAX_DIALECT_TOOLS}"));
        }
        let mut mapped: Vec<Value> = Vec::new();
        for t in tools {
            match (t.get("type").and_then(Value::as_str), t.get("name").and_then(Value::as_str)) {
                (Some("function"), Some(name)) => mapped.push(json!({ "type": "function", "function": {
                    "name": name,
                    "description": t.get("description").cloned().unwrap_or(json!("")),
                    "parameters": t.get("parameters").cloned().unwrap_or(json!({ "type": "object", "properties": {} })),
                } })),
                (Some(k), _) => push_note(&mut notes, &format!("tool-type:ignored:{}", note_token(k))),
                (None, _) => return Err("tool-type-required".to_string()),
            }
        }
        if !mapped.is_empty() {
            obj.insert("tools".into(), Value::Array(mapped));
            match body.get("tool_choice") {
                None => {}
                Some(Value::String(c)) if matches!(c.as_str(), "auto" | "none" | "required") => {
                    obj.insert("tool_choice".into(), json!(c));
                }
                Some(c) if c.get("type").and_then(Value::as_str) == Some("function") => {
                    let name = c
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or("tool_choice-function-without-name")?;
                    obj.insert(
                        "tool_choice".into(),
                        json!({ "type": "function", "function": { "name": name } }),
                    );
                }
                Some(_) => return Err("tool_choice-unsupported".to_string()),
            }
        }
    }
    for ignored in [
        "parallel_tool_calls",
        "store",
        "include",
        "prompt_cache_key",
        "text",
        "service_tier",
    ] {
        if body.get(ignored).is_some() {
            push_note(&mut notes, &format!("{ignored}:ignored"));
        }
    }
    if body.get("reasoning").is_some() {
        notes.push("reasoning:ignored".to_string());
    }
    if body.get("previous_response_id").is_some() {
        notes.push("previous_response_id:ignored-stateless".to_string());
    }
    Ok((neutral, notes))
}

/// Joins the text parts of a Responses content array (`input_text` / `output_text`); other part types are refused
/// by name where only text can go.
fn responses_parts_text(v: &Value) -> Result<String, String> {
    let mut out: Vec<&str> = Vec::new();
    for p in v.as_array().into_iter().flatten() {
        match p.get("type").and_then(Value::as_str) {
            Some("input_text") | Some("output_text") => {
                out.push(p.get("text").and_then(Value::as_str).unwrap_or(""))
            }
            Some(other) => return Err(format!("text-only-part-unsupported:{}", note_token(other))),
            None => return Err("input-part-type-required".to_string()),
        }
    }
    Ok(out.join("\n"))
}

/// Text of already-converted neutral parts (`{"type":"text"}`); an image where only text can go (system or
/// assistant history) is refused by name.
fn converted_parts_text(v: &Value) -> Result<String, String> {
    let mut out: Vec<&str> = Vec::new();
    for p in v.as_array().into_iter().flatten() {
        match p.get("type").and_then(Value::as_str) {
            Some("text") => out.push(p.get("text").and_then(Value::as_str).unwrap_or("")),
            _ => return Err("image-in-text-only-turn-unsupported".to_string()),
        }
    }
    Ok(out.join("\n"))
}

/// Maps a neutral chat answer into the Responses-style `response` shape.
pub fn chat_to_responses(resp: &Value, model: &str) -> Value {
    let mut output: Vec<Value> = Vec::new();
    let mut text = String::new();
    let mut calls: Vec<Value> = Vec::new();
    if let Some(choice) = resp
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        if let Some(message) = choice.get("message") {
            if let Some(t) = message.get("content").and_then(Value::as_str) {
                text = t.to_string();
            }
            calls = message
                .get("tool_calls")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
        }
    }
    if !text.is_empty() {
        output.push(json!({
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [ { "type": "output_text", "text": text } ],
        }));
    }
    // NTI-100: tool calls come back as `function_call` output items.
    for (i, c) in calls.iter().enumerate() {
        let call_id = c
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("call_{i}"));
        output.push(json!({
            "type": "function_call",
            "id": format!("fc_{}", note_token(&call_id)),
            "call_id": call_id,
            "name": c.pointer("/function/name").cloned().unwrap_or(json!("tool")),
            "arguments": c.pointer("/function/arguments").cloned().unwrap_or(json!("{}")),
            "status": "completed",
        }));
    }
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    if let Some(usage) = resp.get("usage") {
        input_tokens = usage
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        output_tokens = usage
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    }
    json!({
        "id": resp.get("id").cloned().unwrap_or(json!("resp-unknown")),
        "object": "response",
        "model": model,
        "status": "completed",
        "output": output,
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
        },
    })
}

// =============================================================================
// 3. AUTOMATIC1111 txt2img (page 06 `J1`)
// =============================================================================

/// The txt2img parameters the adapter maps, with their neutral names
/// (`UNX-API-13`'s `text-to-image` task owns the full set).
const TXT2IMG_MAPPED: &[(&str, &str)] = &[
    ("prompt", "prompt"),
    ("negative_prompt", "negative_prompt"),
    ("steps", "steps"),
    ("width", "width"),
    ("height", "height"),
    ("cfg_scale", "cfg_scale"),
    ("seed", "seed"),
    ("sampler_name", "sampler"),
];

/// Translates an A1111 txt2img request into the neutral image-generation
/// parameters. Unknown fields are refused by name; the decode itself waits
/// on the declared image backend (`UNX-D6`).
pub fn translate_txt2img(body: &Value) -> Result<(Value, Vec<String>), String> {
    if !body.is_object() {
        return Err("request-must-be-an-object".to_string());
    }
    let prompt = body
        .get("prompt")
        .and_then(Value::as_str)
        .ok_or("prompt-required")?;
    if prompt.trim().is_empty() {
        return Err("prompt-empty".to_string());
    }
    let mut notes: Vec<String> = Vec::new();
    let mut neutral = json!({ "task": "text-to-image", "prompt": prompt });
    let obj = neutral.as_object_mut().expect("just built");
    for (from, to) in TXT2IMG_MAPPED {
        if *from == "prompt" {
            continue;
        }
        if let Some(v) = body.get(*from) {
            obj.insert((*to).into(), v.clone());
            notes.push(format!("{from}:mapped-to-{to}"));
        }
    }
    if let Some(bat) = body.get("batch_size").and_then(Value::as_u64) {
        if bat > 1 {
            return Err("batch_size-unsupported:batches-of-one-only".to_string());
        }
        notes.push("batch_size:1-accepted".to_string());
    }
    if let Some(restore) = body.get("restore_faces") {
        if restore.as_bool() == Some(true) {
            notes.push("restore_faces:ignored-decode-side".to_string());
        }
    }
    for known_ignored in [
        "enable_hr",
        "hr_scale",
        "denoising_strength",
        "override_settings",
    ] {
        if body.get(known_ignored).is_some() {
            notes.push(format!("{known_ignored}:ignored-decode-side"));
        }
    }
    // Anything unknown is refused, never dropped silently.
    if let Some(map) = body.as_object() {
        let known: Vec<&str> = TXT2IMG_MAPPED
            .iter()
            .map(|(f, _)| *f)
            .chain([
                "batch_size",
                "restore_faces",
                "enable_hr",
                "hr_scale",
                "denoising_strength",
                "override_settings",
                "sampler_index",
            ])
            .collect();
        for key in map.keys() {
            if !known.contains(&key.as_str()) {
                return Err(format!("field-unsupported:{key}"));
            }
        }
    }
    Ok((neutral, notes))
}

// =============================================================================
// 4. Compatibility tests (one per adapter - the done-when)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_anthropic_messages_translates_and_maps_back() {
        let body = json!({
            "model": "first-model",
            "system": "Be terse.",
            "messages": [
                { "role": "user", "content": [
                    { "type": "text", "text": "Describe the photo." },
                    { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "aWNv" } }
                ]}
            ],
            "max_tokens": 64,
            "temperature": 0.2,
            "top_k": 40,
            "stop_sequences": ["END"],
            "metadata": { "user_id": "u" }
        });
        let (neutral, notes) = translate_anthropic_messages(&body).expect("translates");
        assert_eq!(neutral["max_tokens"], 64);
        assert_eq!(neutral["top_k"], 40);
        assert_eq!(neutral["stop"], json!(["END"]));
        let msgs = neutral["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[0]["content"], "Be terse.");
        let parts = msgs[1]["content"].as_array().unwrap();
        assert_eq!(parts[0]["type"], "text");
        assert_eq!(parts[1]["type"], "image_url");
        assert!(parts[1]["image_url"]["url"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,"));
        assert!(notes.iter().any(|n| n.contains("metadata:ignored")));

        // A tool_use block in a user turn is refused by name, never dropped (NTI-100: allowed in assistant turns).
        let tool_body = json!({
            "model": "m", "max_tokens": 8,
            "messages": [{ "role": "user", "content": [
                { "type": "tool_use", "id": "t", "name": "f", "input": {} }
            ]}]
        });
        assert!(translate_anthropic_messages(&tool_body)
            .unwrap_err()
            .contains("tool_use-block-outside-assistant-turn"));
        // An unknown block type is still refused by name.
        let doc_body = json!({
            "model": "m", "max_tokens": 8,
            "messages": [{ "role": "user", "content": [ { "type": "document", "source": {} } ]}]
        });
        assert!(translate_anthropic_messages(&doc_body)
            .unwrap_err()
            .contains("content-block-unsupported:document"));

        // The response maps back into the message shape.
        let chat = json!({
            "id": "chatcmpl-1",
            "choices": [ { "message": { "role": "assistant", "content": "A photo of a river." }, "finish_reason": "stop" } ],
            "usage": { "prompt_tokens": 12, "completion_tokens": 7 }
        });
        let message = chat_to_anthropic_message(&chat, "first-model");
        assert_eq!(message["type"], "message");
        assert_eq!(message["content"][0]["text"], "A photo of a river.");
        assert_eq!(message["stop_reason"], "end_turn");
        assert_eq!(message["usage"]["input_tokens"], 12);
        assert_eq!(message["usage"]["output_tokens"], 7);
        // A length finish maps to max_tokens.
        let chat_len = json!({
            "choices": [ { "message": { "role": "assistant", "content": "x" }, "finish_reason": "length" } ]
        });
        assert_eq!(
            chat_to_anthropic_message(&chat_len, "m")["stop_reason"],
            "max_tokens"
        );
    }

    #[test]
    fn compat_responses_translates_and_maps_back() {
        let body = json!({
            "model": "first-model",
            "instructions": "Be terse.",
            "input": [
                { "role": "user", "content": [
                    { "type": "input_text", "text": "Hello" },
                    { "type": "input_image", "image_url": "data:image/png;base64,aWNv" }
                ]}
            ],
            "max_output_tokens": 32,
            "temperature": 0.1,
            "reasoning": { "effort": "low" }
        });
        let (neutral, notes) = translate_responses(&body).expect("translates");
        let msgs = neutral["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[0]["content"], "Be terse.");
        assert_eq!(neutral["max_tokens"], 32);
        let parts = msgs[1]["content"].as_array().unwrap();
        assert_eq!(parts[0]["type"], "text");
        assert_eq!(parts[1]["type"], "image_url");
        assert!(notes.iter().any(|n| n.contains("max_output_tokens")));
        assert!(notes.iter().any(|n| n.contains("reasoning:ignored")));

        // A remote image URL is refused (media rules never fetch).
        let remote = json!({
            "model": "m",
            "input": [ { "role": "user", "content": [
                { "type": "input_image", "image_url": "https://example.invalid/x.png" }
            ]}]
        });
        assert!(translate_responses(&remote)
            .unwrap_err()
            .contains("input-image-url-unsupported"));

        // Plain string input translates to a single user message.
        let (plain, _) = translate_responses(&json!({ "input": "hi" })).expect("translates");
        assert_eq!(plain["messages"][0]["content"], "hi");

        // The response maps into the Responses shape with total usage.
        let chat = json!({
            "id": "chatcmpl-2",
            "choices": [ { "message": { "role": "assistant", "content": "Hi there" } } ],
            "usage": { "prompt_tokens": 5, "completion_tokens": 3 }
        });
        let resp = chat_to_responses(&chat, "first-model");
        assert_eq!(resp["object"], "response");
        assert_eq!(resp["output"][0]["content"][0]["text"], "Hi there");
        assert_eq!(resp["usage"]["total_tokens"], 8);
    }

    #[test]
    fn nti100_anthropic_tool_turns_round_trip() {
        // Claude Code shape: system blocks with cache_control, custom tools plus a server tool, a tool round trip.
        let body = json!({
            "model": "m", "max_tokens": 512, "stream": true,
            "system": [ { "type": "text", "text": "You are Claude Code.", "cache_control": { "type": "ephemeral" } } ],
            "tools": [
                { "name": "Write", "description": "write a file",
                  "input_schema": { "type": "object", "properties": { "file_path": { "type": "string" } } } },
                { "type": "web_search_20250305", "name": "web_search" }
            ],
            "tool_choice": { "type": "auto" },
            "messages": [
                { "role": "user", "content": "make hello.py" },
                { "role": "assistant", "content": [
                    { "type": "thinking", "thinking": "plan", "signature": "sig" },
                    { "type": "text", "text": "Writing it." },
                    { "type": "tool_use", "id": "toolu_1", "name": "Write", "input": { "file_path": "hello.py" } }
                ]},
                { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_1", "content": [ { "type": "text", "text": "ok" } ] },
                    { "type": "text", "text": "thanks" }
                ]}
            ]
        });
        let (neutral, notes) = translate_anthropic_messages(&body).expect("translates");
        assert_eq!(neutral["stream"], true);
        assert_eq!(
            neutral["tools"].as_array().unwrap().len(),
            1,
            "server tool left out"
        );
        assert_eq!(neutral["tools"][0]["function"]["name"], "Write");
        assert_eq!(neutral["tool_choice"], "auto");
        let msgs = neutral["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["content"], "You are Claude Code.");
        assert_eq!(msgs[2]["role"], "assistant");
        assert_eq!(msgs[2]["content"], "Writing it.");
        assert_eq!(msgs[2]["tool_calls"][0]["id"], "toolu_1");
        assert_eq!(
            msgs[2]["tool_calls"][0]["function"]["arguments"],
            json!({ "file_path": "hello.py" }).to_string()
        );
        // The tool result comes right after the assistant turn, before the user's own text.
        assert_eq!(msgs[3]["role"], "tool");
        assert_eq!(msgs[3]["tool_call_id"], "toolu_1");
        assert_eq!(msgs[3]["content"], "ok");
        assert_eq!(msgs[4]["role"], "user");
        assert!(notes
            .iter()
            .any(|n| n == "server-tool:ignored:web_search_20250305"));
        assert!(notes.iter().any(|n| n == "thinking-block:ignored"));

        // Answers with tool calls map to tool_use blocks.
        let chat = json!({ "choices": [ { "finish_reason": "tool_calls", "message": { "role": "assistant", "content": "",
            "tool_calls": [ { "id": "call_ab", "type": "function", "function": { "name": "Write", "arguments": "{\"file_path\":\"a.py\"}" } } ] } } ] });
        let m = chat_to_anthropic_message(&chat, "m");
        assert_eq!(m["stop_reason"], "tool_use");
        let tu = m["content"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["type"] == "tool_use")
            .unwrap();
        assert_eq!(tu["id"], "toolu_ab");
        assert_eq!(tu["input"]["file_path"], "a.py");

        // A hostile tool type cannot inject into notes (CWE-117).
        let hostile = json!({ "model": "m", "max_tokens": 8, "messages": [ { "role": "user", "content": "x" } ],
            "tools": [ { "type": "x\nevent: fake", "name": "n" } ] });
        let (_, notes) = translate_anthropic_messages(&hostile).expect("translates");
        assert!(notes.iter().all(|n| !n.contains('\n')));
    }

    #[test]
    fn nti100_anthropic_system_turns_in_messages() {
        // Claude Code 2.x sends system turns inside `messages` too.
        let body = json!({ "model": "m", "max_tokens": 8, "system": [ { "type": "text", "text": "A." } ],
            "thinking": { "type": "adaptive" },
            "messages": [
                { "role": "system", "content": [ { "type": "text", "text": "B." } ] },
                { "role": "user", "content": "hi" },
                { "role": "system", "content": "C." }
            ] });
        let (neutral, notes) = translate_anthropic_messages(&body).expect("translates");
        let msgs = neutral["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["content"], "A.\n\nB.");
        assert_eq!(msgs[1]["content"], "hi");
        assert_eq!(msgs[2]["role"], "user");
        assert_eq!(msgs[2]["content"], "[instructions]\nC.");
        assert!(notes.iter().any(|n| n == "thinking:ignored"));
        assert!(translate_anthropic_messages(
            &json!({ "max_tokens": 8, "messages": [ { "role": "critic", "content": "x" } ] })
        )
        .unwrap_err()
        .contains("message-role-unsupported:critic"));
    }

    #[test]
    fn bml11_thinking_budget_is_read_and_checked() {
        let with = |thinking: Value| {
            json!({ "model": "m", "max_tokens": 64, "thinking": thinking,
                    "messages": [ { "role": "user", "content": "hi" } ] })
        };
        // A budget is read, named in the notes and kept out of the neutral body.
        let body = with(json!({ "type": "enabled", "budget_tokens": 1024 }));
        assert_eq!(anthropic_think_budget(&body), Ok(Some(1024)));
        let (neutral, notes) = translate_anthropic_messages(&body).expect("translates");
        assert_eq!(
            notes,
            ["thinking.budget_tokens:caps-thinking-if-the-model-has-a-thinking-block"]
        );
        assert!(!neutral.to_string().contains("1024"), "{neutral}");
        // Everything else in `thinking` sets no budget and is named as ignored, as before.
        for other in [
            json!({ "type": "adaptive" }),
            json!({ "type": "disabled" }),
            json!({ "type": "disabled", "budget_tokens": 1024 }),
            json!({ "type": "enabled" }),
            json!({ "type": "enabled", "budget_tokens": null }),
            json!({ "budget_tokens": 1024 }),
            json!("enabled"),
        ] {
            let body = with(other);
            assert_eq!(anthropic_think_budget(&body), Ok(None), "{body}");
            let (_, notes) = translate_anthropic_messages(&body).expect("translates");
            assert_eq!(notes, ["thinking:ignored"], "{body}");
        }
        assert_eq!(anthropic_think_budget(&json!({})), Ok(None));
        // SECURITY: a malformed budget is a named refusal that does not repeat the value (CWE-20, CWE-117).
        for bad in [
            json!(0),
            json!(-5),
            json!(1.5),
            json!("1024\nx"),
            json!(true),
            json!([1024]),
        ] {
            let body = with(json!({ "type": "enabled", "budget_tokens": bad }));
            assert_eq!(
                translate_anthropic_messages(&body).unwrap_err(),
                "thinking.budget_tokens-must-be-a-whole-number-above-0",
                "{body}"
            );
        }
        // The largest number JSON can carry is a budget too; the server lowers it.
        let body = with(json!({ "type": "enabled", "budget_tokens": u64::MAX }));
        assert!(anthropic_think_budget(&body).unwrap().is_some());
    }

    #[test]
    fn nti100_responses_developer_role_and_function_calls() {
        // Codex shape: developer instructions, function tools, a call and its output, reasoning items.
        let body = json!({
            "model": "m", "stream": true, "instructions": "Base.",
            "tools": [
                { "type": "function", "name": "shell", "parameters": { "type": "object", "properties": {} } },
                { "type": "web_search" }
            ],
            "tool_choice": "auto", "parallel_tool_calls": false, "store": false,
            "input": [
                { "type": "message", "role": "developer", "content": [ { "type": "input_text", "text": "Be careful." } ] },
                { "type": "message", "role": "user", "content": [ { "type": "input_text", "text": "list files" } ] },
                { "type": "reasoning", "summary": [], "encrypted_content": "zz" },
                { "type": "function_call", "call_id": "call_1", "name": "shell", "arguments": "{\"command\":[\"ls\"]}" },
                { "type": "function_call_output", "call_id": "call_1", "output": "a.py" },
                { "type": "message", "role": "assistant", "content": [ { "type": "output_text", "text": "One file." } ] },
                { "type": "message", "role": "developer", "content": "Later note." }
            ]
        });
        let (neutral, notes) = translate_responses(&body).expect("translates");
        let msgs = neutral["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[0]["content"], "Base.\n\nBe careful.");
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(msgs[2]["role"], "assistant");
        assert_eq!(msgs[2]["tool_calls"][0]["function"]["name"], "shell");
        assert_eq!(msgs[3]["role"], "tool");
        assert_eq!(msgs[3]["content"], "a.py");
        assert_eq!(msgs[4]["content"], "One file.");
        assert_eq!(msgs[5]["role"], "user");
        assert!(msgs[5]["content"]
            .as_str()
            .unwrap()
            .starts_with("[instructions]"));
        assert_eq!(neutral["tools"].as_array().unwrap().len(), 1);
        assert_eq!(neutral["tool_choice"], "auto");
        assert!(notes.iter().any(|n| n == "developer:mapped-to-system"));
        assert!(notes.iter().any(|n| n == "reasoning-item:ignored"));
        assert!(notes.iter().any(|n| n == "tool-type:ignored:web_search"));
        // An unknown role or item type is refused by name.
        assert!(
            translate_responses(&json!({ "input": [ { "role": "critic", "content": "x" } ] }))
                .unwrap_err()
                .contains("input-item-role-unsupported:critic")
        );
        assert!(
            translate_responses(&json!({ "input": [ { "type": "computer_call" } ] }))
                .unwrap_err()
                .contains("input-item-type-unsupported:computer_call")
        );

        // Tool calls in an answer come back as function_call items.
        let chat = json!({ "choices": [ { "message": { "role": "assistant", "content": null,
            "tool_calls": [ { "id": "call_9", "type": "function", "function": { "name": "shell", "arguments": "{}" } } ] } } ] });
        let r = chat_to_responses(&chat, "m");
        assert_eq!(r["output"][0]["type"], "function_call");
        assert_eq!(r["output"][0]["call_id"], "call_9");
        assert_eq!(r["output"][0]["name"], "shell");
    }

    #[test]
    fn compat_txt2img_translates_and_refuses_unknown_fields() {
        let body = json!({
            "prompt": "a quiet river at dawn",
            "negative_prompt": "blurry",
            "steps": 28,
            "width": 512,
            "height": 512,
            "cfg_scale": 7.5,
            "sampler_name": "euler_a",
            "sampler_index": "euler_a",
            "enable_hr": false
        });
        let (neutral, notes) = translate_txt2img(&body).expect("translates");
        assert_eq!(neutral["task"], "text-to-image");
        assert_eq!(neutral["prompt"], "a quiet river at dawn");
        assert_eq!(neutral["negative_prompt"], "blurry");
        assert_eq!(neutral["sampler"], "euler_a");
        assert!(notes
            .iter()
            .any(|n| n.contains("sampler_name:mapped-to-sampler")));
        assert!(notes
            .iter()
            .any(|n| n.contains("enable_hr:ignored-decode-side")));

        // An unknown field is refused by name, never dropped silently.
        let unknown = json!({ "prompt": "x", "banana": true });
        assert!(translate_txt2img(&unknown)
            .unwrap_err()
            .contains("field-unsupported:banana"));
        // Batches over one are refused; a batch of one is a note.
        assert!(
            translate_txt2img(&json!({ "prompt": "x", "batch_size": 4 }))
                .unwrap_err()
                .contains("batch_size-unsupported")
        );
        let (one, one_notes) =
            translate_txt2img(&json!({ "prompt": "x", "batch_size": 1 })).expect("one");
        assert_eq!(one["task"], "text-to-image");
        assert!(one_notes
            .iter()
            .any(|n| n.contains("batch_size:1-accepted")));
    }

    #[test]
    fn adapters_are_declared_with_parity_rows_and_off_by_default() {
        let list = adapters();
        assert_eq!(list.len(), 5);
        assert_eq!(list[0].parity, "PAR-B3");
        assert_eq!(list[1].parity, "PAR-B4");
        assert_eq!(list[2].parity, "J1");
        assert_eq!(list[3].parity, "CAP-560");
        assert_eq!(list[4].parity, "CAP-560");
        for a in list {
            assert!(a.status.len() > 20, "{}", a.id);
            assert!(a.route.starts_with("POST "), "{}", a.id);
        }
        assert!(is_declared("anthropic-messages"));
        assert!(is_declared("responses"));
        assert!(is_declared("image-ui-txt2img"));
        assert!(!is_declared("made-up-dialect"));
    }
}
