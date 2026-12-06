//! File: claude-rust/core/src/mcp_client.rs
//!
//! Purpose: the pure part of NEXUS Desktop's MCP client (owner request 2026-12-06: Claude's connectors in the
//! Develop tab). Builds JSON-RPC 2.0 messages for the Model Context Protocol's streamable HTTP transport
//! (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`) and reads the server's answers, which may
//! come as one JSON document or as a server-sent-event stream. The network calls are in `mcp_bridge.rs`.
//! Inputs: answers from a remote MCP server (untrusted); tool names and arguments from a Develop chat (untrusted).
//! Outputs: checked tool lists and tool results as plain text.
//!
//! Security controls:
//! - Every server field is allow-listed or cleaned: tool names `^[A-Za-z0-9_./-]{1,128}$`, descriptions without
//!   control or bidi characters and capped, input schemas capped at 8 KiB (CWE-20, CWE-1007, CWE-400).
//! - Tool results become text only (pictures are dropped, nothing is executed or rendered as HTML), capped at
//!   64 KiB, and are later fenced as untrusted data in the chat (OWASP LLM01, CWE-94, CWE-79).
//! - Arguments must be a JSON object of at most 64 KiB (CWE-400).
//! - SSE parsing reads only `data:` lines and returns only the response whose id matches the request.
//!
//! Dependencies: serde_json (already in the crate).
//! Attribution: protocol from the Model Context Protocol specification (modelcontextprotocol.io, MIT); see CREDITS.md.

use serde_json::{json, Value};

/// Protocol version this client speaks (the server may answer with an older one it supports).
pub const PROTOCOL_VERSION: &str = "2025-06-18";
/// Most tools kept from one server.
pub const MAX_TOOLS: usize = 200;
/// Most characters of one tool description.
pub const MAX_DESCRIPTION_CHARS: usize = 1000;
/// Largest input schema kept (serialized bytes).
pub const MAX_SCHEMA_BYTES: usize = 8 * 1024;
/// Largest tool result text handed to the chat.
pub const MAX_RESULT_CHARS: usize = 64 * 1024;
/// Largest arguments object sent.
pub const MAX_ARGS_BYTES: usize = 64 * 1024;
/// Largest answer read from a server.
pub const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;

/// One checked tool.
#[derive(Debug, Clone, PartialEq)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    /// The server's own claim that the tool only reads (shown to the person; never trusted for permission).
    pub read_only_hint: bool,
}

impl Tool {
    pub fn to_json(&self) -> Value {
        json!({ "name": self.name, "description": self.description, "inputSchema": self.input_schema, "readOnly": self.read_only_hint })
    }
}

/// True for a tool name of the allowed form.
pub fn is_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/'))
}

/// Removes control, format (bidi, zero-width) and line/paragraph separator characters; keeps newlines and tabs;
/// at most `max` characters.
pub fn clean_text(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| {
            *c == '\n'
                || *c == '\t'
                || !(c.is_control()
                    || matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF | 0x2028 | 0x2029))
        })
        .take(max)
        .collect()
}

/// A JSON-RPC request.
pub fn request(id: u64, method: &str, params: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
}

/// The `initialize` request.
pub fn initialize(id: u64, client_version: &str) -> String {
    request(
        id,
        "initialize",
        json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "NEXUS Desktop", "version": client_version },
        }),
    )
}

/// The `notifications/initialized` notification (no id, no answer expected).
pub fn initialized() -> String {
    json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()
}

/// `tools/list`, optionally from a cursor.
pub fn tools_list(id: u64, cursor: Option<&str>) -> String {
    request(id, "tools/list", match cursor {
        Some(c) => json!({ "cursor": c }),
        None => json!({}),
    })
}

/// `tools/call` after checking the name and arguments.
/// @throws a message for a bad name or arguments.
pub fn tools_call(id: u64, name: &str, arguments: &Value) -> Result<String, &'static str> {
    if !is_tool_name(name) {
        return Err("That is not a tool name this connector offers.");
    }
    if !arguments.is_object() {
        return Err("Tool arguments must be a JSON object.");
    }
    if arguments.to_string().len() > MAX_ARGS_BYTES {
        return Err("The tool arguments are too large (64 KiB at most).");
    }
    Ok(request(id, "tools/call", json!({ "name": name, "arguments": arguments })))
}

/// Finds the JSON-RPC response with `id` in an answer that is either JSON (an object or a batch array) or a
/// server-sent-event stream (`content_type` contains `text/event-stream`).
pub fn find_response(content_type: &str, body: &str, id: u64) -> Option<Value> {
    let pick = |v: Value| -> Option<Value> {
        match v {
            Value::Array(items) => items.into_iter().find(|m| m.get("id").and_then(Value::as_u64) == Some(id)),
            m if m.get("id").and_then(Value::as_u64) == Some(id) => Some(m),
            _ => None,
        }
    };
    if content_type.to_ascii_lowercase().contains("text/event-stream") {
        // Events are separated by a blank line; an event's data is its `data:` lines joined with newlines.
        for event in body.replace("\r\n", "\n").split("\n\n") {
            let data: Vec<&str> = event
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(|d| d.strip_prefix(' ').unwrap_or(d))
                .collect();
            if data.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(&data.join("\n")) {
                if let Some(m) = pick(v) {
                    return Some(m);
                }
            }
        }
        None
    } else {
        serde_json::from_str::<Value>(body).ok().and_then(pick)
    }
}

/// The `result` of a response, or a cleaned error message.
pub fn result_of(response: &Value) -> Result<Value, String> {
    if let Some(e) = response.get("error") {
        let msg = e.get("message").and_then(Value::as_str).unwrap_or("The connector returned an error.");
        return Err(clean_text(msg, 300));
    }
    response.get("result").cloned().ok_or_else(|| "The connector's answer had no result.".to_string())
}

/// Tools from a `tools/list` result, checked, plus the next cursor.
pub fn parse_tools(result: &Value) -> (Vec<Tool>, Option<String>) {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|t| {
                    let name = t.get("name")?.as_str()?;
                    if !is_tool_name(name) {
                        return None;
                    }
                    let title = t.get("title").and_then(Value::as_str).unwrap_or("");
                    let desc = t.get("description").and_then(Value::as_str).unwrap_or(title);
                    let schema = t
                        .get("inputSchema")
                        .filter(|s| s.is_object() && s.to_string().len() <= MAX_SCHEMA_BYTES)
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "object" }));
                    let ro = t
                        .get("annotations")
                        .and_then(|a| a.get("readOnlyHint"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    Some(Tool {
                        name: name.to_string(),
                        description: clean_text(desc, MAX_DESCRIPTION_CHARS),
                        input_schema: schema,
                        read_only_hint: ro,
                    })
                })
                .take(MAX_TOOLS)
                .collect()
        })
        .unwrap_or_default();
    let next = result
        .get("nextCursor")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty() && c.len() <= 512)
        .map(str::to_string);
    (tools, next)
}

/// A `tools/call` result as text: text parts as they are, embedded text resources, links as `name <uri>`,
/// structured content as JSON when there is no text; pictures and audio are left out. Returns (text, is_error).
pub fn result_text(result: &Value) -> (String, bool) {
    let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let mut parts: Vec<String> = Vec::new();
    for c in result.get("content").and_then(Value::as_array).into_iter().flatten() {
        match c.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = c.get("text").and_then(Value::as_str) {
                    parts.push(t.to_string());
                }
            }
            Some("resource") => {
                let r = c.get("resource");
                if let Some(t) = r.and_then(|r| r.get("text")).and_then(Value::as_str) {
                    parts.push(t.to_string());
                } else if let Some(u) = r.and_then(|r| r.get("uri")).and_then(Value::as_str) {
                    parts.push(format!("[resource {u}]"));
                }
            }
            Some("resource_link") => {
                let n = c.get("name").and_then(Value::as_str).unwrap_or("link");
                let u = c.get("uri").and_then(Value::as_str).unwrap_or("");
                parts.push(format!("{n} <{u}>"));
            }
            Some("image") | Some("audio") => parts.push("[media left out]".into()),
            _ => {}
        }
    }
    if parts.is_empty() {
        if let Some(s) = result.get("structuredContent") {
            parts.push(s.to_string());
        }
    }
    (clean_text(&parts.join("\n\n"), MAX_RESULT_CHARS), is_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_requests_and_checks_calls() {
        let r: Value = serde_json::from_str(&initialize(1, "1.0.0")).unwrap();
        assert_eq!(r["method"], "initialize");
        assert_eq!(r["params"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(serde_json::from_str::<Value>(&initialized()).unwrap().get("id").is_none());
        assert!(tools_call(2, "search_issues", &json!({ "q": "x" })).is_ok());
        assert!(tools_call(2, "rm -rf", &json!({})).is_err());
        assert!(tools_call(2, "ok", &json!([1])).is_err());
        assert!(tools_call(2, "ok", &json!({ "a": "x".repeat(MAX_ARGS_BYTES) })).is_err());
    }

    #[test]
    fn reads_json_and_sse_answers() {
        let j = r#"{"jsonrpc":"2.0","id":3,"result":{"tools":[]}}"#;
        assert!(find_response("application/json", j, 3).is_some());
        assert!(find_response("application/json", j, 4).is_none());
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\n\
data: \"result\":{\"ok\":1}}\n\n";
        let m = find_response("text/event-stream; charset=utf-8", sse, 7).unwrap();
        assert_eq!(m["result"]["ok"], 1);
        assert_eq!(result_of(&json!({"error": {"message": "nope\u{202e}"}})).unwrap_err(), "nope");
    }

    #[test]
    fn checks_tools_and_results() {
        let (tools, next) = parse_tools(&json!({
            "tools": [
                { "name": "list_issues", "description": "Lists\u{200b} issues", "inputSchema": { "type": "object" }, "annotations": { "readOnlyHint": true } },
                { "name": "bad name!", "description": "x" },
                { "name": "big", "inputSchema": { "type": "object", "d": "x".repeat(MAX_SCHEMA_BYTES) } }
            ],
            "nextCursor": "abc"
        }));
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].description, "Lists issues");
        assert!(tools[0].read_only_hint);
        assert_eq!(tools[1].input_schema, json!({ "type": "object" }));
        assert_eq!(next.as_deref(), Some("abc"));
        let (t, err) = result_text(&json!({ "content": [
            { "type": "text", "text": "one" },
            { "type": "image", "data": "AAAA", "mimeType": "image/png" },
            { "type": "resource_link", "name": "Doc", "uri": "https://x.example/d" }
        ], "isError": true }));
        assert!(err);
        assert_eq!(t, "one\n\n[media left out]\n\nDoc <https://x.example/d>");
        assert_eq!(result_text(&json!({ "structuredContent": { "n": 1 } })).0, "{\"n\":1}");
    }
}
