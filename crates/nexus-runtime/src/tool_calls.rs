// =============================================================================
// File: crates/nexus-runtime/src/tool_calls.rs
// Purpose: OpenAI-compatible Tool/Function Calling (`tools`, `tool_choice`,
//          non-streaming `message.tool_calls`, and SSE incremental
//          `delta.tool_calls` with `finish_reason: "tool_calls"`) for
//          `nexus-runtime` (`NX-P8` — closes P2P-AI `NX-P2` runtime parity
//          blocker in `docs/architecture/p2p-ai-porting-and-orchestration-plan.md`).
// Inputs:  OpenAI `tools` array, `tool_choice` policy, and raw model output text.
// Outputs: Deterministic tool system prompt block, validated `ChatToolCall`
//          records with canonical JSON `arguments`, and OpenAI SSE chunk arrays.
// Trust boundary: Untrusted tool schema JSON and untrusted LLM output strings.
// Security controls:
//   - CWE-1333 / CWE-400: Zero backtracking regexes; linear O(N) tag/brace
//     scanner capped at `MAX_TOOL_DEFS` (64) and `MAX_TOOL_CALLS_PER_TURN` (16).
//   - OWASP LLM07 / CWE-20: Validates every emitted tool call's `function.name`
//     against the declared `tools` allowlist and verifies `arguments` parses as
//     a JSON object before surfacing `tool_calls` to callers.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum tool definitions accepted on a single `/v1/chat/completions` call (`CWE-400`).
pub const MAX_TOOL_DEFS: usize = 64;
/// Maximum tool calls extracted from a single assistant turn (`CWE-400`).
pub const MAX_TOOL_CALLS_PER_TURN: usize = 16;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolFunctionDef {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub parameters: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    #[serde(rename = "type")]
    pub kind: String,
    pub function: ToolFunctionDef,
}

/// Normalised `tool_choice` policy (`"none"` | `"auto"` | `"required"` | forced function name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizedToolChoice {
    None,
    Auto,
    Required,
    Named(String),
}

impl NormalizedToolChoice {
    pub fn from_json(raw: Option<&serde_json::Value>) -> Result<Self, String> {
        let Some(v) = raw else {
            return Ok(Self::Auto);
        };
        match v {
            serde_json::Value::Null => Ok(Self::Auto),
            serde_json::Value::String(s) => match s.as_str() {
                "none" => Ok(Self::None),
                "auto" => Ok(Self::Auto),
                "required" | "any" => Ok(Self::Required),
                other => Err(format!("unsupported tool_choice string '{other}'")),
            },
            serde_json::Value::Object(obj) => {
                let fn_name = obj
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(|n| n.as_str())
                    .or_else(|| obj.get("name").and_then(|n| n.as_str()))
                    .ok_or_else(|| "object tool_choice missing function.name".to_string())?;
                Ok(Self::Named(fn_name.to_string()))
            }
            _ => Err("invalid tool_choice type".to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatToolCallFunction {
    pub name: String,
    /// Guaranteed to be a valid serialized JSON object string (`"{...}"`).
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: ChatToolCallFunction,
}

/// Validates the incoming `tools` list (`<= 64` functions, non-empty ASCII/identifier names).
pub fn validate_tool_definitions(tools: &[ToolDefinition]) -> Result<(), String> {
    if tools.len() > MAX_TOOL_DEFS {
        return Err(format!(
            "tools count {} exceeds limit {MAX_TOOL_DEFS}",
            tools.len()
        ));
    }
    for t in tools {
        if t.kind != "function" {
            return Err(format!(
                "unsupported tool type '{}' (expected 'function')",
                t.kind
            ));
        }
        let name = t.function.name.trim();
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(format!("invalid tool function.name '{name}'"));
        }
    }
    Ok(())
}

/// Formats a compact, deterministic tool-calling instruction block injected into
/// the prompt when `tools` are provided and `tool_choice != None` (`NX-P8`).
pub fn format_tools_prompt_block(
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
) -> String {
    if tools.is_empty() || *choice == NormalizedToolChoice::None {
        return String::new();
    }
    let mut s = String::from(
        "\n[NEXUS_TOOLS]\nYou may call the following functions when needed. Emit each call inside <tool_call>{\"name\":\"<fn>\",\"arguments\":{...}}</tool_call>:\n",
    );
    for t in tools {
        let params = t
            .function
            .parameters
            .as_ref()
            .cloned()
            .unwrap_or_else(|| serde_json::json!({"type": "object", "properties": {}}));
        let line = serde_json::json!({
            "name": t.function.name,
            "description": t.function.description.as_deref().unwrap_or(""),
            "parameters": params,
        });
        s.push_str(&line.to_string());
        s.push('\n');
    }
    match choice {
        NormalizedToolChoice::Required => {
            s.push_str(
                "Policy: You MUST emit at least one <tool_call>...</tool_call> in this turn.\n",
            );
        }
        NormalizedToolChoice::Named(name) => {
            s.push_str(&format!(
                "Policy: You MUST call function \"{name}\" using <tool_call>...</tool_call>.\n"
            ));
        }
        _ => {}
    }
    s.push_str("[/NEXUS_TOOLS]\n");
    s
}

/// Hermes/Qwen-style tool block for ChatML models whose own template asks for `<tools>` and `<tool_call>` tags
/// (Qwen2.5 and similar). Appended to the system turn exactly as that template phrases it, so a small model sees the
/// format it was trained on instead of the generic NEXUS block (RRW1-08 real-model finding).
pub fn format_tools_prompt_block_hermes(
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
) -> String {
    if tools.is_empty() || *choice == NormalizedToolChoice::None {
        return String::new();
    }
    let mut s = String::from(
        "\n\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\nYou are provided with function signatures within <tools></tools> XML tags:\n<tools>",
    );
    for t in tools {
        s.push('\n');
        s.push_str(&python_style_json(
            &serde_json::to_value(t).unwrap_or_default(),
        ));
    }
    s.push_str("\n</tools>\n\nFor each function call, return a json object with function name and arguments within <tool_call></tool_call> XML tags:\n<tool_call>\n{\"name\": <function-name>, \"arguments\": <args-json-object>}\n</tool_call>");
    match choice {
        NormalizedToolChoice::Required => {
            s.push_str("\nYou MUST emit at least one <tool_call> in this turn.")
        }
        NormalizedToolChoice::Named(name) => s.push_str(&format!(
            "\nYou MUST call the function \"{name}\" using <tool_call>."
        )),
        _ => {}
    }
    s
}

/// JSON text with Python `json.dumps` spacing (`", "` and `": "`), the form ChatML tool templates render with
/// `tojson`; small models are sensitive to it. Key order is the order of the value's map.
fn python_style_json(v: &serde_json::Value) -> String {
    use serde_json::Value;
    match v {
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(python_style_json)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Object(m) => {
            // serde_json keeps keys sorted, so restore the conventional JSON-Schema / tool order first.
            const FIRST: [&str; 9] = [
                "type",
                "function",
                "name",
                "description",
                "parameters",
                "properties",
                "required",
                "items",
                "enum",
            ];
            let rank = |k: &str| FIRST.iter().position(|f| *f == k).unwrap_or(FIRST.len());
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.cmp(b)));
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| format!(
                        "{}: {}",
                        serde_json::to_string(k).unwrap_or_default(),
                        python_style_json(&m[*k])
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        other => other.to_string(),
    }
}

/// Deterministically parses `<tool_call>{...}</tool_call>` tags or standalone
/// JSON tool-call objects from `raw_text`, validating each call against `tools`
/// and returning `(remaining_assistant_content, extracted_tool_calls)` (`NX-P8`).
pub fn extract_tool_calls(
    raw_text: &str,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
) -> (Option<String>, Vec<ChatToolCall>) {
    if tools.is_empty() || *choice == NormalizedToolChoice::None {
        return (Some(raw_text.to_string()), Vec::new());
    }

    let mut calls = Vec::new();
    let mut residual = String::new();
    let mut rest = raw_text;

    // 1. Scan `<tool_call>...</tool_call>` blocks in linear time (zero regexes!).
    while let Some(open_idx) = rest.find("<tool_call>") {
        residual.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + "<tool_call>".len()..];
        if let Some(close_idx) = after_open.find("</tool_call>") {
            let candidate = after_open[..close_idx].trim();
            if calls.len() < MAX_TOOL_CALLS_PER_TURN {
                if let Some(call) = parse_single_tool_json(candidate, tools, choice, calls.len()) {
                    calls.push(call);
                }
            }
            rest = &after_open[close_idx + "</tool_call>".len()..];
        } else {
            // Unclosed `<tool_call>` — try parsing remainder as JSON if complete.
            let candidate = after_open.trim();
            if calls.len() < MAX_TOOL_CALLS_PER_TURN {
                if let Some(call) = parse_single_tool_json(candidate, tools, choice, calls.len()) {
                    calls.push(call);
                    rest = "";
                    break;
                }
            }
            residual.push_str(&rest[open_idx..]);
            rest = "";
            break;
        }
    }
    residual.push_str(rest);

    // 2. Fallback: if no `<tool_call>` tag was used, check if the trimmed output
    //    itself (or a ```json ... ``` fenced block) is a valid tool call object/array.
    if calls.is_empty() {
        let trimmed = strip_json_fence(raw_text.trim());
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let items: Vec<&serde_json::Value> = match &val {
                    serde_json::Value::Array(arr) => arr.iter().collect(),
                    serde_json::Value::Object(obj) => {
                        if let Some(serde_json::Value::Array(tc)) = obj.get("tool_calls") {
                            tc.iter().collect()
                        } else {
                            vec![&val]
                        }
                    }
                    _ => Vec::new(),
                };
                for item in items.into_iter().take(MAX_TOOL_CALLS_PER_TURN) {
                    if let Some(call) = parse_tool_value(item, tools, choice, calls.len()) {
                        calls.push(call);
                    }
                }
                if !calls.is_empty() {
                    residual.clear();
                }
            }
        }
    }

    let cleaned = residual.trim().to_string();
    let content_opt = if cleaned.is_empty() && !calls.is_empty() {
        None
    } else {
        Some(if calls.is_empty() {
            raw_text.to_string()
        } else {
            cleaned
        })
    };
    (content_opt, calls)
}

fn strip_json_fence(s: &str) -> &str {
    let s1 = s
        .strip_prefix("```json")
        .or_else(|| s.strip_prefix("```"))
        .unwrap_or(s);
    s1.strip_suffix("```").unwrap_or(s1).trim()
}

fn parse_single_tool_json(
    candidate: &str,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
    index: usize,
) -> Option<ChatToolCall> {
    let val: serde_json::Value = serde_json::from_str(strip_json_fence(candidate)).ok()?;
    parse_tool_value(&val, tools, choice, index)
}

/// Checks tool-call arguments against the JSON-Schema subset tools use: an object schema with `properties`,
/// `required`, `enum` and the basic `type`s. Unknown argument names are refused unless the schema sets
/// `additionalProperties: true` (a model that echoes schema keywords such as `type` is hallucinating arguments).
pub fn arguments_match_schema(args: &serde_json::Value, schema: &serde_json::Value) -> bool {
    use serde_json::Value;
    let Some(args) = args.as_object() else {
        return false;
    };
    let Some(schema) = schema.as_object() else {
        return true;
    };
    let props = schema.get("properties").and_then(Value::as_object);
    if let Some(Value::Array(required)) = schema.get("required") {
        if required
            .iter()
            .filter_map(Value::as_str)
            .any(|k| !args.contains_key(k))
        {
            return false;
        }
    }
    let extra_ok = schema
        .get("additionalProperties")
        .and_then(Value::as_bool)
        .unwrap_or(props.is_none());
    for (key, value) in args {
        let Some(prop) = props.and_then(|p| p.get(key)) else {
            if extra_ok {
                continue;
            }
            return false;
        };
        if !value_matches_type(value, prop) {
            return false;
        }
    }
    true
}

fn value_matches_type(value: &serde_json::Value, schema: &serde_json::Value) -> bool {
    use serde_json::Value;
    if let Some(Value::Array(allowed)) = schema.get("enum") {
        if !allowed.contains(value) {
            return false;
        }
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("string") => value.is_string(),
        Some("number") => value.is_number(),
        Some("integer") => value.is_i64() || value.is_u64(),
        Some("boolean") => value.is_boolean(),
        Some("array") => value.is_array(),
        Some("object") => value.is_object(),
        Some("null") => value.is_null(),
        _ => true,
    }
}

fn parse_tool_value(
    val: &serde_json::Value,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
    index: usize,
) -> Option<ChatToolCall> {
    let obj = val.as_object()?;
    let (name, args_raw) = if let Some(fn_obj) = obj.get("function").and_then(|f| f.as_object()) {
        (fn_obj.get("name")?.as_str()?, fn_obj.get("arguments"))
    } else {
        (
            obj.get("name").or_else(|| obj.get("tool"))?.as_str()?,
            obj.get("arguments").or_else(|| obj.get("parameters")),
        )
    };

    // SECURITY (OWASP LLM07): Must match a declared tool in `tools` AND satisfy `tool_choice`.
    if !tools.iter().any(|t| t.function.name == name) {
        return None;
    }
    if let NormalizedToolChoice::Named(expected) = choice {
        if name != expected {
            return None;
        }
    }

    let args_json_str = match args_raw {
        None | Some(serde_json::Value::Null) => "{}".to_string(),
        Some(serde_json::Value::Object(map)) => serde_json::to_string(map).ok()?,
        Some(serde_json::Value::String(s)) => {
            let parsed: serde_json::Value = serde_json::from_str(s).ok()?;
            if !parsed.is_object() {
                return None;
            }
            serde_json::to_string(&parsed).ok()?
        }
        _ => return None,
    };

    // SECURITY (OWASP LLM07, CWE-20): arguments must satisfy the declared parameter schema; a call with invented,
    // missing or wrongly typed arguments is not returned as a tool call (RRW1-08).
    if let Some(schema) = tools
        .iter()
        .find(|t| t.function.name == name)
        .and_then(|t| t.function.parameters.as_ref())
    {
        let args: serde_json::Value = serde_json::from_str(&args_json_str).ok()?;
        if !arguments_match_schema(&args, schema) {
            return None;
        }
    }

    let mut id_hasher = Sha256::new();
    id_hasher.update(name.as_bytes());
    id_hasher.update(b":");
    id_hasher.update(args_json_str.as_bytes());
    id_hasher.update(b":");
    id_hasher.update(index.to_le_bytes());
    let id_hex = hex::encode(id_hasher.finalize());

    Some(ChatToolCall {
        id: format!("call_{}", &id_hex[..16]),
        kind: "function".to_string(),
        function: ChatToolCallFunction {
            name: name.to_string(),
            arguments: args_json_str,
        },
    })
}

/// Builds OpenAI-compatible incremental SSE `chat.completion.chunk` JSON objects
/// for `tool_calls` (streaming function header chunk + arguments delta chunk +
/// final `finish_reason: "tool_calls"` chunk, `NX-P8`).
pub fn build_openai_tool_call_sse_chunks(
    completion_id: &str,
    created: u64,
    model: &str,
    content_prefix: Option<&str>,
    calls: &[ChatToolCall],
) -> Vec<serde_json::Value> {
    let mut chunks = Vec::new();
    if let Some(txt) = content_prefix.filter(|s| !s.is_empty()) {
        chunks.push(serde_json::json!({
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant", "content": txt },
                "finish_reason": serde_json::Value::Null
            }]
        }));
    }
    for (idx, tc) in calls.iter().enumerate() {
        // Chunk A: tool call id + function name (`arguments: ""`)
        chunks.push(serde_json::json!({
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {
                    "role": if idx == 0 && content_prefix.is_none() { serde_json::json!("assistant") } else { serde_json::Value::Null },
                    "tool_calls": [{
                        "index": idx,
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": ""
                        }
                    }]
                },
                "finish_reason": serde_json::Value::Null
            }]
        }));
        // Chunk B: streamed `arguments` JSON payload
        chunks.push(serde_json::json!({
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": idx,
                        "function": {
                            "arguments": tc.function.arguments
                        }
                    }]
                },
                "finish_reason": serde_json::Value::Null
            }]
        }));
    }
    chunks.push(serde_json::json!({
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": "tool_calls"
        }]
    }));
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tools() -> Vec<ToolDefinition> {
        vec![ToolDefinition {
            kind: "function".to_string(),
            function: ToolFunctionDef {
                name: "get_weather".to_string(),
                description: Some("Lookup city weather".to_string()),
                parameters: Some(serde_json::json!({
                    "type": "object",
                    "properties": { "city": { "type": "string" } },
                    "required": ["city"]
                })),
            },
        }]
    }

    #[test]
    fn extracts_tagged_and_raw_json_tool_calls_and_rejects_undeclared_tools() {
        let tools = sample_tools();
        let raw = "Let me check.\n<tool_call>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Paris\"}}</tool_call>";
        let (content, calls) = extract_tool_calls(raw, &tools, &NormalizedToolChoice::Auto);
        assert_eq!(content.as_deref(), Some("Let me check."));
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "get_weather");
        assert_eq!(calls[0].function.arguments, "{\"city\":\"Paris\"}");

        // Undeclared tool `rm_rf` is ignored (`OWASP LLM07`).
        let rogue = "<tool_call>{\"name\":\"rm_rf\",\"arguments\":{}}</tool_call>";
        let (_, rcalls) = extract_tool_calls(rogue, &tools, &NormalizedToolChoice::Auto);
        assert!(rcalls.is_empty());

        let sse = build_openai_tool_call_sse_chunks("chatcmpl-1", 100, "test", None, &calls);
        assert_eq!(
            sse.last().unwrap()["choices"][0]["finish_reason"],
            "tool_calls"
        );
    }

    /// `UNX-API-15` containment: template text is untrusted input. The
    /// scanner is a fixed linear parser - a hostile template is never
    /// evaluated, tool names stay on the declared allowlist, and template
    /// text that survives does so verbatim as data, never as rendered output.
    #[test]
    fn hostile_template_text_is_contained_by_the_tool_scanner() {
        let tools = sample_tools();
        // A template payload inside a tool-call block is not valid JSON, so
        // no call is emitted and the text passes through untouched - it is
        // never interpreted, evaluated or re-rendered (`UNX-API-15`).
        let hostile =
            "Answer: {{ ''.__class__.__mro__[1].__subclasses__() }}\n<tool_call>{{ 7*7 }}</tool_call>";
        let (content, calls) = extract_tool_calls(hostile, &tools, &NormalizedToolChoice::Auto);
        assert!(
            calls.is_empty(),
            "template text must not become a tool call"
        );
        assert_eq!(
            content.as_deref(),
            Some(hostile),
            "hostile text passes through verbatim"
        );
        // Template text naming a declared tool with non-object arguments is
        // dropped: arguments must be a JSON object, never a template string.
        let sneaky = r#"<tool_call>{"name":"get_weather","arguments":"{{ 7*7 }}"}</tool_call>"#;
        let (_, calls) = extract_tool_calls(sneaky, &tools, &NormalizedToolChoice::Auto);
        assert!(calls.is_empty(), "template string arguments are refused");
        // Template text inside a *valid* argument travels as data: the
        // canonical JSON arguments carry it verbatim - nothing is evaluated.
        let templated =
            r#"<tool_call>{"name":"get_weather","arguments":{"city":"{{ 7*7 }}"}}</tool_call>"#;
        let (_, calls) = extract_tool_calls(templated, &tools, &NormalizedToolChoice::Auto);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.arguments, r#"{"city":"{{ 7*7 }}"}"#);
        // With no tools declared the raw text is returned untouched.
        let (content, calls) = extract_tool_calls(hostile, &[], &NormalizedToolChoice::Auto);
        assert!(calls.is_empty());
        assert_eq!(content.as_deref(), Some(hostile));
    }

    /// RRW1-08: arguments must satisfy the declared schema.
    #[test]
    fn arguments_are_checked_against_the_tool_schema() {
        let schema = serde_json::json!({"type":"object","properties":{"city":{"type":"string"},"days":{"type":"integer"},"unit":{"type":"string","enum":["c","f"]}},"required":["city"]});
        assert!(arguments_match_schema(
            &serde_json::json!({"city":"Paris"}),
            &schema
        ));
        assert!(arguments_match_schema(
            &serde_json::json!({"city":"Paris","days":3,"unit":"c"}),
            &schema
        ));
        assert!(
            !arguments_match_schema(&serde_json::json!({}), &schema),
            "missing required"
        );
        assert!(
            !arguments_match_schema(&serde_json::json!({"city":1}), &schema),
            "wrong type"
        );
        assert!(
            !arguments_match_schema(
                &serde_json::json!({"city":"Paris","type":"object"}),
                &schema
            ),
            "invented key"
        );
        assert!(
            !arguments_match_schema(&serde_json::json!({"city":"Paris","unit":"k"}), &schema),
            "enum"
        );
        assert!(arguments_match_schema(
            &serde_json::json!({"city":"Paris","x":1}),
            &serde_json::json!({"type":"object","properties":{"city":{"type":"string"}},"additionalProperties":true})
        ));
    }

    /// RRW1-08: the Hermes block must equal the text Qwen2.5's own template renders (checked against transformers).
    #[test]
    fn hermes_block_matches_qwen_template_text() {
        let tools: Vec<ToolDefinition> = serde_json::from_value(serde_json::json!([{"type":"function","function":{"name":"get_weather","description":"Get weather for a city","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}])).unwrap();
        let got = format_tools_prompt_block_hermes(&tools, &NormalizedToolChoice::Auto);
        let want = "\n\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\nYou are provided with function signatures within <tools></tools> XML tags:\n<tools>\n{\"type\": \"function\", \"function\": {\"name\": \"get_weather\", \"description\": \"Get weather for a city\", \"parameters\": {\"type\": \"object\", \"properties\": {\"city\": {\"type\": \"string\"}}, \"required\": [\"city\"]}}}\n</tools>\n\nFor each function call, return a json object with function name and arguments within <tool_call></tool_call> XML tags:\n<tool_call>\n{\"name\": <function-name>, \"arguments\": <args-json-object>}\n</tool_call>";
        assert_eq!(got, want);
    }
}
