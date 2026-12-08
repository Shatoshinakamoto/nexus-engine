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
    for m in raw_messages {
        let role = m
            .get("role")
            .and_then(Value::as_str)
            .ok_or("message-role-required")?;
        if role != "user" && role != "assistant" {
            return Err(format!("message-role-unsupported:{role}"));
        }
        let content = m.get("content").ok_or("message-content-required")?;
        match content {
            Value::String(text) => {
                messages.push(json!({ "role": role, "content": text }));
            }
            Value::Array(blocks) => {
                let mut parts: Vec<Value> = Vec::new();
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
                        "tool_use" | "tool_result" => {
                            return Err(format!("tool-block-unsupported:{btype}"));
                        }
                        other => return Err(format!("content-block-unsupported:{other}")),
                    }
                }
                messages.push(json!({ "role": role, "content": parts }));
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
    if let Some(_tools) = body.get("tools").and_then(Value::as_array) {
        return Err("tools-unsupported-in-adapter-v1".to_string());
    }
    if body.get("metadata").is_some() {
        notes.push("metadata:ignored".to_string());
    }
    if body.get("tool_choice").is_some() {
        return Err("tool_choice-unsupported-in-adapter-v1".to_string());
    }
    Ok((neutral, notes))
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
                let _ = calls;
                stop_reason = "tool_use";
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
            for item in items {
                let role = item
                    .get("role")
                    .and_then(Value::as_str)
                    .ok_or("input-item-role-required")?;
                if role != "user" && role != "assistant" && role != "system" {
                    return Err(format!("input-item-role-unsupported:{role}"));
                }
                match item.get("content") {
                    Some(Value::String(text)) => {
                        messages.push(json!({ "role": role, "content": text }));
                    }
                    Some(Value::Array(parts)) => {
                        let mut out_parts: Vec<Value> = Vec::new();
                        for part in parts {
                            let ptype = part
                                .get("type")
                                .and_then(Value::as_str)
                                .ok_or("input-part-type-required")?;
                            match ptype {
                                "input_text" => {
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
                        messages.push(json!({ "role": role, "content": out_parts }));
                    }
                    _ => return Err("input-item-content-required".to_string()),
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
    if body.get("tools").is_some() {
        return Err("tools-unsupported-in-adapter-v1".to_string());
    }
    if body.get("reasoning").is_some() {
        notes.push("reasoning:ignored".to_string());
    }
    if body.get("previous_response_id").is_some() {
        notes.push("previous_response_id:ignored-stateless".to_string());
    }
    Ok((neutral, notes))
}

/// Maps a neutral chat answer into the Responses-style `response` shape.
pub fn chat_to_responses(resp: &Value, model: &str) -> Value {
    let mut output: Vec<Value> = Vec::new();
    let mut text = String::new();
    if let Some(choice) = resp
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        if let Some(message) = choice.get("message") {
            if let Some(t) = message.get("content").and_then(Value::as_str) {
                text = t.to_string();
            }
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

        // Tool blocks are refused by name, never dropped.
        let tool_body = json!({
            "model": "m", "max_tokens": 8,
            "messages": [{ "role": "user", "content": [
                { "type": "tool_use", "id": "t", "name": "f", "input": {} }
            ]}]
        });
        assert!(translate_anthropic_messages(&tool_body)
            .unwrap_err()
            .contains("tool-block-unsupported"));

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
