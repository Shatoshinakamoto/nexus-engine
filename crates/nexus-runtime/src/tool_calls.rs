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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Most levels of a parameter schema [`harmony_type`] follows before it writes `any` (CWE-674: schemas are caller
/// input, so recursion is bounded).
const MAX_HARMONY_TYPE_DEPTH: usize = 8;

/// PRC-19: the `# Tools` section of a Harmony developer turn (gpt-oss): a TypeScript `namespace functions` with one
/// `type name = (_: {..}) => any;` per tool, as OpenAI's openai-harmony renderer writes it. `choice` adds one plain
/// sentence when a call is required. Empty when there is nothing to offer.
///
/// # Security
/// Every description line is prefixed with `// ` and property names that are not identifiers are quoted, so caller
/// text cannot end a comment line or the namespace (CWE-74). The caller already validated names and sizes.
pub fn format_tools_harmony(tools: &[ToolDefinition], choice: &NormalizedToolChoice) -> String {
    if tools.is_empty() || *choice == NormalizedToolChoice::None {
        return String::new();
    }
    let mut s = String::from("# Tools\n\n## functions\n\nnamespace functions {\n\n");
    for t in tools {
        push_comment(&mut s, "", t.function.description.as_deref().unwrap_or(""));
        let props = t
            .function
            .parameters
            .as_ref()
            .filter(|p| p.get("properties").is_some_and(has_entries));
        match props {
            Some(p) => {
                s.push_str(&format!("type {} = (_: {{\n", t.function.name));
                push_harmony_properties(&mut s, "", p, 0);
                s.push_str("}) => any;\n\n");
            }
            None => s.push_str(&format!("type {} = () => any;\n\n", t.function.name)),
        }
    }
    s.push_str("} // namespace functions");
    match choice {
        NormalizedToolChoice::Required => {
            s.push_str("\n\nYou must call at least one of these functions in this turn.")
        }
        NormalizedToolChoice::Named(name) => {
            s.push_str(&format!("\n\nYou must call functions.{name} in this turn."))
        }
        _ => {}
    }
    s
}

/// True for a JSON object with at least one entry.
fn has_entries(v: &serde_json::Value) -> bool {
    v.as_object().is_some_and(|m| !m.is_empty())
}

/// Appends `text` as `// ` comment lines (nothing for empty text); a newline in the text starts a new comment line.
fn push_comment(s: &mut String, indent: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    for line in text.lines() {
        s.push_str(&format!("{indent}// {line}\n"));
    }
}

/// Writes the properties of an object schema, one `name?: type,` per line with description and default comments.
fn push_harmony_properties(s: &mut String, indent: &str, schema: &serde_json::Value, depth: usize) {
    use serde_json::Value;
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return;
    };
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for (name, p) in props {
        push_comment(
            s,
            indent,
            p.get("description").and_then(Value::as_str).unwrap_or(""),
        );
        let plain = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'-'));
        // SECURITY: any other name is written as a JSON string, so it cannot add lines or braces (CWE-74).
        let shown = if plain {
            name.clone()
        } else {
            serde_json::to_string(name).unwrap_or_default()
        };
        let optional = if required.contains(&name.as_str()) {
            ""
        } else {
            "?"
        };
        s.push_str(&format!(
            "{indent}{shown}{optional}: {},",
            harmony_type(p, indent, depth)
        ));
        if let Some(d) = p.get("default") {
            let text = match d {
                Value::String(v) => v.replace(['\n', '\r'], " "),
                other => other.to_string(),
            };
            s.push_str(&format!(" // default: {text}"));
        }
        s.push('\n');
    }
}

/// The TypeScript type of one JSON-Schema node (the subset tools use); anything unknown is `any`.
fn harmony_type(p: &serde_json::Value, indent: &str, depth: usize) -> String {
    use serde_json::Value;
    if depth >= MAX_HARMONY_TYPE_DEPTH {
        return "any".into();
    }
    let union = |parts: Vec<String>| {
        if parts.is_empty() {
            "any".to_string()
        } else {
            parts.join(" | ")
        }
    };
    if let Some(values) = p.get("enum").and_then(Value::as_array) {
        return union(values.iter().map(Value::to_string).collect());
    }
    if let Some(any) = p
        .get("oneOf")
        .or_else(|| p.get("anyOf"))
        .and_then(Value::as_array)
    {
        return union(
            any.iter()
                .map(|v| harmony_type(v, indent, depth + 1))
                .collect(),
        );
    }
    let named = |name: &str| match name {
        "string" => "string".to_string(),
        "number" | "integer" => "number".to_string(),
        "boolean" => "boolean".to_string(),
        "null" => "null".to_string(),
        "array" => match p.get("items") {
            Some(items) => {
                let inner = harmony_type(items, indent, depth + 1);
                if inner.contains(" | ") {
                    format!("({inner})[]")
                } else {
                    format!("{inner}[]")
                }
            }
            None => "any[]".to_string(),
        },
        "object" if p.get("properties").is_some_and(has_entries) => {
            let deeper = format!("{indent}    ");
            let mut body = String::from("{\n");
            push_harmony_properties(&mut body, &deeper, p, depth + 1);
            body.push_str(&deeper);
            body.push('}');
            body
        }
        "object" => "object".to_string(),
        _ => "any".to_string(),
    };
    match p.get("type") {
        Some(Value::String(name)) => {
            let base = named(name);
            if p.get("nullable") == Some(&Value::Bool(true)) {
                format!("{base} | null")
            } else {
                base
            }
        }
        Some(Value::Array(names)) => {
            union(names.iter().filter_map(Value::as_str).map(named).collect())
        }
        _ => "any".into(),
    }
}

/// PRC-19: the text a Harmony turn shows the user. A reply that was opened as `<|start|>assistant` arrives as
/// `<|channel|>analysis<|message|>..<|channel|>final<|message|>..`: only `final` is the answer. Without one, the
/// `commentary` text written for the user is returned, and a turn that is only reasoning (cut off by the token cap)
/// gives an empty string. `None` when `raw` is not a Harmony turn, so other families are untouched.
///
/// Security: the reasoning channel is never returned as assistant content (CWE-200); linear scans (CWE-1333).
fn harmony_visible_text(raw: &str) -> Option<String> {
    if !raw.trim_start().starts_with("<|channel|>") {
        return None;
    }
    let (mut answer, mut preamble) = (String::new(), String::new());
    for part in raw.split("<|channel|>").skip(1) {
        let Some((header, body)) = part.split_once("<|message|>") else {
            continue;
        };
        let end = ["<|start|>", "<|end|>", "<|return|>", "<|call|>"]
            .iter()
            .filter_map(|m| body.find(m))
            .min()
            .unwrap_or(body.len());
        let channel = header.split_whitespace().next().unwrap_or("");
        match channel {
            "final" => answer.push_str(&body[..end]),
            "commentary" if !header.contains("to=") => preamble.push_str(&body[..end]),
            _ => {}
        }
    }
    let text = if answer.trim().is_empty() {
        preamble
    } else {
        answer
    };
    Some(text.trim().to_string())
}

/// Added after the definitions of a Llama 3.1+ tool prompt. With the template's text alone Llama 3.2 3B called a
/// function on every turn, also for "Hello", and called again instead of answering from a result. This sentence
/// reduces both, without removing them: on questions that were not used to choose it, 2 of 4 plain questions were
/// still answered with a call-shaped text (measured 2026-12-22, `docs/features/native-tool-calls.md` section 8).
const LLAMA3_WHEN_TO_CALL: &str = "When one of these functions can do what the user asks, reply with only the JSON function call. For anything else, or once a function result answers the user, reply normally in plain text.";

/// PRC-19: rewrites a request's messages into the tool form of Llama 3.1, 3.2 and 3.3's own chat template, in its
/// system-turn variant (`tools_in_user_message = false`): `Environment: ipython` and the template's fixed date
/// lines, the JSON-call instruction, the definitions (`json.dumps(indent=4)`), [`LLAMA3_WHEN_TO_CALL`], then the
/// caller's system text. Earlier calls read `{"name": .., "parameters": ..}`. Text only: the renderer still encodes
/// every turn as text, so no control token can be forged (CWE-74).
///
/// The date is the template's own default instead of today's, so equal requests give equal prompts.
/// `ollama_template`: Ollama's Llama 3.2 template writes the date line itself, so the environment lines are left out.
pub fn apply_llama3_tools(
    messages: &mut Vec<crate::tokenizer::ChatMessageInput>,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
    ollama_template: bool,
) {
    if tools.is_empty() || *choice == NormalizedToolChoice::None {
        return;
    }
    let mut block = String::from(if ollama_template {
        ""
    } else {
        "Environment: ipython\nCutting Knowledge Date: December 2023\nToday Date: 26 Jul 2024\n\n"
    });
    block.push_str(
        "You have access to the following functions. To call a function, please respond with JSON for a function call.Respond in the format {\"name\": function name, \"parameters\": dictionary of argument name and its value}.Do not use variables.\n\n",
    );
    for t in tools {
        block.push_str(&python_indented_json(
            &serde_json::to_value(t).unwrap_or_default(),
            0,
        ));
        block.push_str("\n\n");
    }
    match choice {
        NormalizedToolChoice::Required => block.push_str("You must respond with a function call."),
        NormalizedToolChoice::Named(name) => {
            block.push_str(&format!("You must call the function \"{name}\"."))
        }
        _ => block.push_str(LLAMA3_WHEN_TO_CALL),
    }
    match messages.first_mut().filter(|m| m.role == "system") {
        Some(sys) => sys.content = format!("{block}\n\n{}", sys.content.trim()),
        None => messages.insert(
            0,
            crate::tokenizer::ChatMessageInput {
                role: "system".into(),
                content: block,
            },
        ),
    }
    for m in messages
        .iter_mut()
        .filter(|m| m.role.eq_ignore_ascii_case("assistant"))
    {
        let (text, calls) = split_rendered_history_calls(&m.content);
        if calls.is_empty() {
            continue;
        }
        let list = calls
            .iter()
            .map(|(name, args)| {
                format!(
                    "{{\"name\": {}, \"parameters\": {args}}}",
                    serde_json::to_string(name).unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        m.content = if text.trim().is_empty() {
            list
        } else {
            format!("{text}\n{list}")
        };
    }
}

/// PRC-19: a tool result as the JSON value a `{"content": ..}` result object holds: the result itself when it is
/// JSON, otherwise a JSON string. Re-serialised either way, so it cannot close the object early (CWE-74).
pub(crate) fn tool_result_json(content: &str) -> String {
    let value = serde_json::from_str::<serde_json::Value>(content)
        .unwrap_or_else(|_| serde_json::Value::String(content.to_string()));
    python_style_json(&value)
}

/// Conventional JSON-Schema / tool key order: serde_json keeps keys sorted, templates show them in this order.
fn conventional_keys(m: &serde_json::Map<String, serde_json::Value>) -> Vec<&String> {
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
    keys
}

/// JSON text as Python's `json.dumps(v, indent=4)` writes it, with [`conventional_keys`] order. Recursion depth is
/// that of an already parsed value, which serde_json caps at 128 (CWE-674).
fn python_indented_json(v: &serde_json::Value, level: usize) -> String {
    use serde_json::Value;
    let (pad, end) = ("    ".repeat(level + 1), "    ".repeat(level));
    match v {
        Value::Array(a) if !a.is_empty() => format!(
            "[\n{}\n{end}]",
            a.iter()
                .map(|x| format!("{pad}{}", python_indented_json(x, level + 1)))
                .collect::<Vec<_>>()
                .join(",\n")
        ),
        Value::Object(m) if !m.is_empty() => format!(
            "{{\n{}\n{end}}}",
            conventional_keys(m)
                .iter()
                .map(|k| format!(
                    "{pad}{}: {}",
                    serde_json::to_string(k).unwrap_or_default(),
                    python_indented_json(&m[*k], level + 1)
                ))
                .collect::<Vec<_>>()
                .join(",\n")
        ),
        other => other.to_string(),
    }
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
            let keys = conventional_keys(m);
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

    // 1b. NRT-6: the families' own call syntax when no `<tool_call>` tag was used (Mistral `[TOOL_CALLS]`, Llama
    //     3.1 `<function=name>`, Harmony `to=functions.name`, Llama 3 `<|python_tag|>` prefix).
    if calls.is_empty() {
        if let Some((native_residual, native_calls)) =
            extract_native_family_calls(raw_text, tools, choice)
        {
            residual = native_residual;
            calls = native_calls;
        }
    }

    // 1c. PC-NXDB-43-1: Qwen2.5-Coder-7B sometimes wraps its call in the tag that holds the tool LIST in its own
    //     template, `<tools>{"name": .., "arguments": ..}</tools>`. Same validation as every other path: the name
    //     must be a declared tool and the arguments must parse, so plain prose inside `<tools>` stays content.
    if calls.is_empty() {
        if let Some((tag_residual, tag_calls)) = extract_tools_tag_calls(raw_text, tools, choice) {
            residual = tag_residual;
            calls = tag_calls;
        }
    }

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
            harmony_visible_text(raw_text).unwrap_or_else(|| raw_text.to_string())
        } else {
            cleaned
        })
    };
    (content_opt, calls)
}

/// Parses `<tools>{call}</tools>` / `<tools>[calls]</tools>` blocks (PC-NXDB-43-1). Returns None when no block
/// holds a valid call for a declared tool.
///
/// Security: linear scan with `find` (no regex, CWE-1333); at most `MAX_TOOL_CALLS_PER_TURN` calls; every call
/// goes through `parse_tool_value` (declared name, parsed arguments), CWE-20.
fn extract_tools_tag_calls(
    raw_text: &str,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
) -> Option<(String, Vec<ChatToolCall>)> {
    const OPEN: &str = "<tools>";
    const CLOSE: &str = "</tools>";
    let mut calls = Vec::new();
    let mut residual = String::new();
    let mut rest = raw_text;
    while let Some(o) = rest.find(OPEN) {
        let after = &rest[o + OPEN.len()..];
        let Some(c) = after.find(CLOSE) else { break };
        let body = strip_json_fence(after[..c].trim());
        let before = calls.len();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
            let items: Vec<&serde_json::Value> = match &val {
                serde_json::Value::Array(arr) => arr.iter().collect(),
                serde_json::Value::Object(_) => vec![&val],
                _ => Vec::new(),
            };
            for item in items {
                if calls.len() >= MAX_TOOL_CALLS_PER_TURN {
                    break;
                }
                if let Some(call) = parse_tool_value(item, tools, choice, calls.len()) {
                    calls.push(call);
                }
            }
        }
        // A block that held no valid call stays in the content as the model wrote it.
        if calls.len() == before {
            residual.push_str(&rest[..o + OPEN.len() + c + CLOSE.len()]);
        } else {
            residual.push_str(&rest[..o]);
        }
        rest = &after[c + CLOSE.len()..];
    }
    residual.push_str(rest);
    if calls.is_empty() {
        None
    } else {
        Some((residual, calls))
    }
}

/// Most bytes of one history tool call's `arguments` accepted from the request (`CWE-400`, NRT-6).
pub const MAX_HISTORY_ARGUMENT_BYTES: usize = 64 * 1024;

/// NRT-6: parses the call syntax a model family writes natively when it does not use `<tool_call>` tags, and
/// returns `(text before the first call, calls)`. `None` when no family marker is present, so the caller keeps its
/// own fallback. Recognised forms:
///
/// * Mistral v3: `[TOOL_CALLS] [{"name": .., "arguments": {..}}, ..]`
/// * Mistral v11+: `[TOOL_CALLS]name[ARGS]{..}` (repeated per call)
/// * Llama 3.1 custom form: `<function=name>{..}</function>`
/// * Harmony (gpt-oss): `.. to=functions.name .. <|message|>{..}<|call|>` (or the same text with the control
///   tokens already dropped by the decoder)
/// * Llama 3.x: `<|python_tag|>{"name": .., "parameters": {..}}`
///
/// # Security
/// Linear scans over `str::find` with no regexes (CWE-1333); at most [`MAX_TOOL_CALLS_PER_TURN`] calls (CWE-400);
/// every call still goes through [`parse_tool_value`], so the name must be a declared tool, `tool_choice` must allow
/// it and the arguments must match the declared schema (OWASP LLM07, CWE-20).
fn extract_native_family_calls(
    raw_text: &str,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
) -> Option<(String, Vec<ChatToolCall>)> {
    let mut calls = Vec::new();
    // Mistral.
    if let Some(first) = raw_text.find("[TOOL_CALLS]") {
        let residual = raw_text[..first].to_string();
        let mut rest = &raw_text[first..];
        while let Some(body) = rest.strip_prefix("[TOOL_CALLS]") {
            if calls.len() >= MAX_TOOL_CALLS_PER_TURN {
                break;
            }
            let body = body.trim_start();
            if body.starts_with('[') || body.starts_with('{') {
                // v3: one JSON array (or object) of calls.
                let (val, used) = json_prefix(body)?;
                let items: Vec<&serde_json::Value> = match &val {
                    serde_json::Value::Array(a) => a.iter().collect(),
                    other => vec![other],
                };
                for item in items
                    .into_iter()
                    .take(MAX_TOOL_CALLS_PER_TURN - calls.len())
                {
                    calls.push(parse_tool_value(item, tools, choice, calls.len())?);
                }
                rest = body[used..].trim_start();
            } else {
                // v11: name[ARGS]{json}
                let args_at = body.find("[ARGS]")?;
                let name = body[..args_at].trim();
                let (args, used) = json_prefix(&body[args_at + "[ARGS]".len()..])?;
                let item = serde_json::json!({ "name": name, "arguments": args });
                calls.push(parse_tool_value(&item, tools, choice, calls.len())?);
                rest = body[args_at + "[ARGS]".len() + used..].trim_start();
            }
        }
        return (!calls.is_empty()).then_some((residual, calls));
    }
    // Llama 3.1 `<function=name>{..}</function>`.
    if let Some(first) = raw_text.find("<function=") {
        let residual = raw_text[..first].to_string();
        let mut rest = &raw_text[first..];
        while let Some(body) = rest.strip_prefix("<function=") {
            if calls.len() >= MAX_TOOL_CALLS_PER_TURN {
                break;
            }
            let name_end = body.find('>')?;
            let name = &body[..name_end];
            let after = &body[name_end + 1..];
            let close = after.find("</function>")?;
            let args: serde_json::Value = serde_json::from_str(after[..close].trim()).ok()?;
            let item = serde_json::json!({ "name": name, "arguments": args });
            calls.push(parse_tool_value(&item, tools, choice, calls.len())?);
            rest = after[close + "</function>".len()..].trim_start();
        }
        return (!calls.is_empty()).then_some((residual, calls));
    }
    // Harmony recipient header.
    if let Some(first) = raw_text.find("to=functions.") {
        let mut rest = &raw_text[first..];
        // The text before a Harmony call is the analysis channel (reasoning), never assistant content.
        let residual = String::new();
        while let Some(at) = rest.find("to=functions.") {
            if calls.len() >= MAX_TOOL_CALLS_PER_TURN {
                break;
            }
            let body = &rest[at + "to=functions.".len()..];
            let name_len = body
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                .count();
            let name = &body[..name_len];
            let open = body[name_len..].find('{')? + name_len;
            let (args, used) = json_prefix(&body[open..])?;
            let item = serde_json::json!({ "name": name, "arguments": args });
            calls.push(parse_tool_value(&item, tools, choice, calls.len())?);
            rest = &body[open + used..];
        }
        return (!calls.is_empty()).then_some((residual, calls));
    }
    // Llama 3.x python tag followed by a JSON call (or several separated by `;`).
    if let Some(at) = raw_text.find("<|python_tag|>") {
        let residual = raw_text[..at].to_string();
        let mut rest = raw_text[at + "<|python_tag|>".len()..].trim_start();
        while rest.starts_with('{') && calls.len() < MAX_TOOL_CALLS_PER_TURN {
            let (val, used) = json_prefix(rest)?;
            calls.push(parse_tool_value(&val, tools, choice, calls.len())?);
            rest = rest[used..]
                .trim_start()
                .trim_start_matches(';')
                .trim_start();
        }
        return (!calls.is_empty()).then_some((residual, calls));
    }
    // Attribute spelling `<tool_call name="fn" arguments={..}>` (PRC-19). Some Mistral-family models emit the call
    // name and arguments as XML attributes of a self-contained tag instead of JSON inside `<tool_call>..</tool_call>`
    // (which the caller's step 1 handles). This branch catches that spelling.
    if let Some(res) = extract_attr_tag_calls(raw_text, tools, choice) {
        return Some(res);
    }
    None
}

/// PRC-19: parses the attribute spelling `<tool_call name="fn" arguments={..}>` (or `arguments="{..}"`, the
/// arguments object given as a quoted JSON string) that some Mistral-family models emit instead of JSON inside
/// `<tool_call>..</tool_call>`. Returns `(text before the first call, calls)`, or `None` when no such tag holds a
/// valid call for a declared tool (so a bare `<tool_call name="...">` naming an undeclared tool stays content).
///
/// # Security
/// Linear scans over `str::find` with no regexes (CWE-1333); at most [`MAX_TOOL_CALLS_PER_TURN`] calls (CWE-400);
/// `name`/`arguments` are routed through [`parse_tool_value`], so the name must be a declared tool, `tool_choice`
/// must allow it and the arguments must match the declared schema (OWASP LLM07, CWE-20). The arguments value is
/// parsed with serde_json (never string-concatenated into a query/command), so embedded markup stays inert (CWE-74).
fn extract_attr_tag_calls(
    raw_text: &str,
    tools: &[ToolDefinition],
    choice: &NormalizedToolChoice,
) -> Option<(String, Vec<ChatToolCall>)> {
    const OPEN: &str = "<tool_call";
    let mut calls = Vec::new();
    let mut first_at: Option<usize> = None;
    let mut cursor = 0usize;
    while let Some(rel) = raw_text[cursor..].find(OPEN) {
        let tag_at = cursor + rel;
        let after = &raw_text[tag_at + OPEN.len()..];
        // Require whitespace after the tag name so the JSON-content form `<tool_call>` is left to the caller, and so
        // `<tool_callback>`-style text is never mistaken for a call.
        if !after.chars().next().is_some_and(char::is_whitespace) {
            cursor = tag_at + OPEN.len();
            continue;
        }
        // Attributes are read from this tag only: a key found past the next tag belongs to that one.
        let limit = after.find(OPEN).unwrap_or(after.len());
        if !["name=", "arguments="]
            .iter()
            .all(|key| after.find(key).is_some_and(|at| at < limit))
        {
            cursor = tag_at + OPEN.len();
            continue;
        }
        // SECURITY: read the `name` and `arguments` attributes directly rather than hunting for the closing `>`,
        // which an arguments JSON string could legitimately contain (CWE-20 / avoids mis-parsing).
        let (Some(name), Some((args, args_end))) =
            (attr_quoted(after, "name="), attr_json(after, "arguments="))
        else {
            cursor = tag_at + OPEN.len();
            continue;
        };
        if first_at.is_none() {
            first_at = Some(tag_at);
        }
        if calls.len() < MAX_TOOL_CALLS_PER_TURN {
            let item = serde_json::json!({ "name": name, "arguments": args });
            // SECURITY: an undeclared name or schema-mismatched arguments yield None and are skipped (CWE-20).
            if let Some(call) = parse_tool_value(&item, tools, choice, calls.len()) {
                calls.push(call);
            }
        }
        cursor = tag_at + OPEN.len() + args_end;
    }
    let first = first_at?;
    (!calls.is_empty()).then(|| (raw_text[..first].to_string(), calls))
}

/// Reads a `key="value"` attribute's double-quoted value, searching from the front of `s`. Returns the value, or
/// `None` when the key or its closing quote is absent. Linear `find` only (CWE-1333).
fn attr_quoted(s: &str, key: &str) -> Option<String> {
    let at = s.find(key)? + key.len();
    let v = s[at..].strip_prefix('"')?;
    let end = v.find('"')?;
    Some(v[..end].to_string())
}

/// Reads an `arguments=` attribute whose value is either a bare JSON object/array (`arguments={..}`) or a quoted
/// JSON string (`arguments="{..}"`). Returns the parsed value and the byte offset in `s` just past the value, or
/// `None` when the key is absent or the value does not parse as JSON. Uses serde_json's streaming reader so nested
/// braces and quotes are handled exactly (CWE-1333, linear; CWE-20, validated JSON).
fn attr_json(s: &str, key: &str) -> Option<(serde_json::Value, usize)> {
    let at = s.find(key)? + key.len();
    let tail = &s[at..];
    let lead = tail.len() - tail.trim_start().len();
    let v = &tail[lead..];
    if v.starts_with('{') || v.starts_with('[') {
        let (val, used) = json_prefix(v)?;
        Some((val, at + lead + used))
    } else if v.starts_with('"') {
        // Quoted JSON string: decode the string token, then parse its contents as JSON.
        let (sval, used) = json_prefix(v)?;
        let inner = sval.as_str()?;
        let parsed: serde_json::Value = serde_json::from_str(inner).ok()?;
        Some((parsed, at + lead + used))
    } else {
        None
    }
}

/// Parses one JSON value at the start of `s` and returns it with the byte length it used (the rest of `s` is left
/// for the caller). Uses serde_json's streaming reader, so nesting and strings with braces are handled exactly.
fn json_prefix(s: &str) -> Option<(serde_json::Value, usize)> {
    let mut stream = serde_json::Deserializer::from_str(s).into_iter::<serde_json::Value>();
    let val = stream.next()?.ok()?;
    Some((val, stream.byte_offset()))
}

/// NRT-6: renders the `tool_calls` of an assistant message in the request history as the text the tool prompt asks
/// the model to write (`<tool_call>\n{"name": .., "arguments": {..}}\n</tool_call>`, Qwen/Hermes spacing), so a
/// multi-turn tool loop shows the model its own earlier calls. Calls are joined with `\n`.
///
/// Each entry is the OpenAI shape `{"id": .., "type": "function", "function": {"name": .., "arguments": ".."}}`;
/// `arguments` may be a JSON string (OpenAI) or an object (Ollama).
///
/// # Errors
/// A fixed message when there are more than [`MAX_TOOL_CALLS_PER_TURN`] calls, a name is not a plain tool name,
/// or `arguments` is not a JSON object within [`MAX_HISTORY_ARGUMENT_BYTES`].
///
/// # Security
/// The history is caller input: names use the same character allow-list as tool definitions and the arguments
/// are re-serialised from parsed JSON, so they cannot carry raw markup outside a JSON string (CWE-20, CWE-74,
/// CWE-400).
pub fn render_history_tool_calls(calls: &[serde_json::Value]) -> Result<String, String> {
    if calls.len() > MAX_TOOL_CALLS_PER_TURN {
        return Err(format!(
            "at most {MAX_TOOL_CALLS_PER_TURN} tool_calls are accepted per assistant message"
        ));
    }
    let mut parts = Vec::with_capacity(calls.len());
    for call in calls {
        let f = call
            .get("function")
            .and_then(|f| f.as_object())
            .ok_or_else(|| "an assistant tool_call requires a function object".to_string())?;
        let name = f.get("name").and_then(|n| n.as_str()).unwrap_or("");
        // SECURITY: same allow-list as tool definitions (CWE-20).
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err("an assistant tool_call has an invalid function.name".into());
        }
        let args: serde_json::Value = match f.get("arguments") {
            None | Some(serde_json::Value::Null) => serde_json::json!({}),
            Some(serde_json::Value::String(s)) => {
                if s.len() > MAX_HISTORY_ARGUMENT_BYTES {
                    return Err("an assistant tool_call's arguments exceed the size cap".into());
                }
                serde_json::from_str(s)
                    .map_err(|_| "an assistant tool_call's arguments are not JSON".to_string())?
            }
            Some(v) => v.clone(),
        };
        if !args.is_object() {
            return Err("an assistant tool_call's arguments must be a JSON object".into());
        }
        let rendered = python_style_json(&args);
        if rendered.len() > MAX_HISTORY_ARGUMENT_BYTES {
            return Err("an assistant tool_call's arguments exceed the size cap".into());
        }
        parts.push(format!(
            "<tool_call>\n{{\"name\": {}, \"arguments\": {}}}\n</tool_call>",
            serde_json::to_string(name).unwrap_or_default(),
            rendered
        ));
    }
    Ok(parts.join("\n"))
}

/// True for the runtime's internal `nexus.` message roles (the tool-definition carrier), which a client may not send:
/// their text lands where the renderer writes tool definitions (CWE-74).
pub fn is_internal_role(role: &str) -> bool {
    role.get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("nexus."))
}

/// An assistant message's text with its history `tool_calls` rendered after it ([`render_history_tool_calls`]);
/// the text alone when there are none. Shared by `/v1/chat/completions` and `/api/chat`.
///
/// # Errors
/// A fixed message when a non-assistant message carries calls or a call is malformed (CWE-20).
pub fn append_history_tool_calls(
    role: &str,
    content: String,
    calls: Option<&[serde_json::Value]>,
) -> Result<String, String> {
    let Some(calls) = calls.filter(|c| !c.is_empty()) else {
        return Ok(content);
    };
    // SECURITY: only assistant turns may carry calls; the renderer validates names, sizes and JSON (CWE-20).
    if !role.eq_ignore_ascii_case("assistant") {
        return Err("only assistant messages may carry tool_calls".into());
    }
    let rendered = render_history_tool_calls(calls)?;
    Ok(if content.trim().is_empty() {
        rendered
    } else {
        format!("{content}\n{rendered}")
    })
}

/// NRT-6: the inverse of [`render_history_tool_calls`] for renderers with native call tokens (Mistral): splits an
/// assistant history text into its leading text and the `(name, arguments JSON)` of each trailing call block. Only
/// the exact form the renderer writes is recognised; anything else stays text.
pub fn split_rendered_history_calls(content: &str) -> (&str, Vec<(String, String)>) {
    let Some(first) = content.find("<tool_call>\n{\"name\": ") else {
        return (content, Vec::new());
    };
    let mut calls = Vec::new();
    let mut rest = &content[first..];
    while let Some(body) = rest.strip_prefix("<tool_call>\n") {
        let Some(end) = body.find("\n</tool_call>") else {
            return (content, Vec::new());
        };
        let Ok(serde_json::Value::Object(obj)) =
            serde_json::from_str::<serde_json::Value>(&body[..end])
        else {
            return (content, Vec::new());
        };
        let (Some(name), Some(args)) = (
            obj.get("name").and_then(|n| n.as_str()),
            obj.get("arguments"),
        ) else {
            return (content, Vec::new());
        };
        calls.push((name.to_string(), python_style_json(args)));
        rest = body[end + "\n</tool_call>".len()..].trim_start_matches('\n');
    }
    if !rest.trim().is_empty() || calls.len() > MAX_TOOL_CALLS_PER_TURN {
        return (content, Vec::new());
    }
    (content[..first].trim_end_matches('\n'), calls)
}

/// NRT-6: the request's tool definitions as the JSON array a native tool block carries (Python `json.dumps`
/// spacing, conventional key order, like the templates' `tools | tojson`).
pub fn tools_definition_json(tools: &[ToolDefinition]) -> String {
    serde_json::to_value(tools)
        .map(|v| python_style_json(&v))
        .unwrap_or_else(|_| "[]".into())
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

/// Replaces top-level string arguments by the number or boolean they spell when the schema declares exactly that
/// type (`"100"` for `number`, `"true"` for `boolean`). Anything that is not the plain JSON spelling of that type is
/// left alone, so nothing is guessed (CWE-20).
fn unquote_scalars(args: &mut serde_json::Value, schema: &serde_json::Value) {
    let Some(args) = args.as_object_mut() else {
        return;
    };
    for (name, value) in args.iter_mut() {
        let wanted = schema
            .get("properties")
            .and_then(|p| p.get(name))
            .and_then(|p| p.get("type"))
            .and_then(|t| t.as_str());
        let Some(parsed) = value
            .as_str()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s.trim()).ok())
        else {
            continue;
        };
        let fits = match wanted {
            Some("number") => parsed.is_number(),
            Some("integer") => parsed.is_i64() || parsed.is_u64(),
            Some("boolean") => parsed.is_boolean(),
            _ => false,
        };
        if fits {
            *value = parsed;
        }
    }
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

    let mut args_json_str = match args_raw {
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
        let mut args: serde_json::Value = serde_json::from_str(&args_json_str).ok()?;
        if !arguments_match_schema(&args, schema) {
            // PRC-19: Llama 3.2 writes `"amount": "100"` for a number. Quoted scalars are unquoted where the schema
            // asks for one, and the result must then pass the same check.
            unquote_scalars(&mut args, schema);
            if !arguments_match_schema(&args, schema) {
                return None;
            }
            args_json_str = serde_json::to_string(&args).ok()?;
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

    /// PRC-19: a Mistral-family model emitted the attribute spelling
    /// `<tool_call name="fn" arguments={..}>` instead of JSON inside the tag, which the PC pass saw go unparsed.
    #[test]
    fn extracts_attribute_form_tool_call_tag() {
        let tools = sample_tools();

        // Bare-JSON arguments attribute, self-contained tag (the exact PC-observed spelling).
        let raw = "<tool_call name=\"get_weather\" arguments={\"city\":\"Paris\"}>";
        let (content, calls) = extract_tool_calls(raw, &tools, &NormalizedToolChoice::Auto);
        assert_eq!(calls.len(), 1, "attribute-form call not parsed");
        assert_eq!(calls[0].function.name, "get_weather");
        assert_eq!(calls[0].function.arguments, "{\"city\":\"Paris\"}");
        assert_eq!(content.as_deref(), None);

        // Quoted-JSON-string arguments attribute, with leading prose that must stay as content.
        let raw2 =
            "Sure.\n<tool_call name=\"get_weather\" arguments=\"{\\\"city\\\":\\\"Tokyo\\\"}\">";
        let (content2, calls2) = extract_tool_calls(raw2, &tools, &NormalizedToolChoice::Auto);
        assert_eq!(calls2.len(), 1);
        assert_eq!(calls2[0].function.arguments, "{\"city\":\"Tokyo\"}");
        assert_eq!(content2.as_deref(), Some("Sure."));

        // SECURITY: an undeclared tool in the attribute form is ignored and stays content (OWASP LLM07, CWE-20).
        let rogue = "<tool_call name=\"rm_rf\" arguments={}>";
        let (rcontent, rcalls) = extract_tool_calls(rogue, &tools, &NormalizedToolChoice::Auto);
        assert!(rcalls.is_empty());
        assert_eq!(rcontent.as_deref(), Some(rogue));

        // The JSON-content form `<tool_call>{..}</tool_call>` still parses (no regression from the new branch).
        let legacy =
            "<tool_call>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Rome\"}}</tool_call>";
        let (_, lcalls) = extract_tool_calls(legacy, &tools, &NormalizedToolChoice::Auto);
        assert_eq!(lcalls.len(), 1);
        assert_eq!(lcalls[0].function.arguments, "{\"city\":\"Rome\"}");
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

    /// PRC-19: attributes are read from their own tag, never from a later one.
    #[test]
    fn attribute_form_does_not_borrow_from_the_next_tag() {
        let tools = sample_tools();
        let auto = NormalizedToolChoice::Auto;
        let raw =
            r#"<tool_call name="get_weather"> <tool_call name="other" arguments={"city":"Rome"}>"#;
        assert!(extract_tool_calls(raw, &tools, &auto).1.is_empty());
    }

    /// PRC-19: quoted numbers and booleans are accepted only where the schema asks for that type.
    #[test]
    fn quoted_scalars_are_unquoted_to_the_declared_type() {
        let mut tools = sample_tools();
        tools[0].function.parameters = Some(serde_json::json!({"type": "object", "properties": {
            "amount": {"type": "number"}, "days": {"type": "integer"}, "on": {"type": "boolean"},
            "city": {"type": "string"}}}));
        let call = |args: &str| {
            let raw = format!("{{\"name\": \"get_weather\", \"parameters\": {args}}}");
            let (_, calls) = extract_tool_calls(&raw, &tools, &NormalizedToolChoice::Auto);
            calls.first().map(|c| c.function.arguments.clone())
        };
        assert_eq!(
            call(r#"{"amount": "100", "days": "3", "on": "true", "city": "7"}"#).as_deref(),
            Some(r#"{"amount":100,"city":"7","days":3,"on":true}"#)
        );
        for bad in [
            r#"{"amount": "a hundred"}"#,
            r#"{"days": "3.5"}"#,
            r#"{"on": "yes"}"#,
            r#"{"amount": "[1]"}"#,
        ] {
            assert_eq!(call(bad), None, "{bad}");
        }
    }

    /// PRC-19: a Harmony turn opened without a channel shows only its answer, never its reasoning (CWE-200).
    #[test]
    fn harmony_turns_show_only_the_final_text() {
        let tools = sample_tools();
        let auto = NormalizedToolChoice::Auto;
        let text = |raw: &str| extract_tool_calls(raw, &tools, &auto).0;
        assert_eq!(
            text("<|channel|>analysis<|message|>Secret plan.<|start|>assistant<|channel|>final<|message|>It is 4.").as_deref(),
            Some("It is 4.")
        );
        assert_eq!(
            text("<|channel|>analysis<|message|>Cut off her").as_deref(),
            Some("")
        );
        assert_eq!(
            text("<|channel|>commentary<|message|>One moment.<|end|>").as_deref(),
            Some("One moment.")
        );
        assert_eq!(text("Plain text.").as_deref(), Some("Plain text."));
        // The header order of the model's own template: recipient before the channel.
        let (content, calls) = extract_tool_calls(
            "<|channel|>analysis<|message|>Need it.<|start|>assistant to=functions.get_weather<|channel|>commentary <|constrain|>json<|message|>{\"city\":\"Paris\"}",
            &tools,
            &auto,
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.arguments, "{\"city\":\"Paris\"}");
        assert_eq!(content, None);
    }

    /// PRC-19: schema shapes the golden prompt does not have, and hostile names and descriptions (CWE-74, CWE-674).
    #[test]
    fn harmony_types_are_bounded_and_inert() {
        let schema = serde_json::json!({"type": "object", "required": ["a"], "properties": {
            "a": {"type": "object", "properties": {"x": {"type": "number", "description": "an x"}}},
            "b": {"type": ["string", "null"], "default": "k\n}"},
            "c": {"type": "array", "items": {"oneOf": [{"type": "string"}, {"type": "integer"}]}},
            "d}\n": {"type": "boolean", "description": "one\n} // namespace functions"}
        }});
        let mut s = String::new();
        push_harmony_properties(&mut s, "", &schema, 0);
        assert_eq!(
            s,
            "a: {\n    // an x\n    x?: number,\n    },\nb?: string | null, // default: k }\nc?: (string | number)[],\n// one\n// } // namespace functions\n\"d}\\n\"?: boolean,\n"
        );
        let mut deep = serde_json::json!({"type": "string"});
        for _ in 0..60 {
            deep = serde_json::json!({"type": "array", "items": deep});
        }
        assert_eq!(
            harmony_type(&deep, "", 0),
            format!("any{}", "[]".repeat(MAX_HARMONY_TYPE_DEPTH))
        );
    }

    /// NRT-6: each family's own call syntax is parsed into the same validated call.
    #[test]
    fn native_family_call_syntaxes_are_parsed() {
        let tools = sample_tools();
        let auto = NormalizedToolChoice::Auto;
        let cases = [
            ("mistral v3", "[TOOL_CALLS] [{\"name\": \"get_weather\", \"arguments\": {\"city\": \"Paris\"}}]", None),
            ("mistral v11", "[TOOL_CALLS]get_weather[ARGS]{\"city\": \"Paris\"}", None),
            ("mistral text first", "Let me check.[TOOL_CALLS]get_weather[ARGS]{\"city\": \"Paris\"}", Some("Let me check.")),
            ("llama 3.1 function tag", "<function=get_weather>{\"city\": \"Paris\"}</function>", None),
            ("llama python tag", "<|python_tag|>{\"name\": \"get_weather\", \"parameters\": {\"city\": \"Paris\"}}", None),
            (
                "harmony with markers",
                "<|channel|>analysis<|message|>Need weather.<|end|><|start|>assistant<|channel|>commentary to=functions.get_weather <|constrain|>json<|message|>{\"city\": \"Paris\"}<|call|>",
                None,
            ),
            ("harmony decoded", "analysisNeed weather.assistantcommentary to=functions.get_weather json{\"city\":\"Paris\"}", None),
        ];
        for (label, text, residual) in cases {
            let (content, calls) = extract_tool_calls(text, &tools, &auto);
            assert_eq!(calls.len(), 1, "{label}");
            assert_eq!(calls[0].function.name, "get_weather", "{label}");
            assert_eq!(
                calls[0].function.arguments, "{\"city\":\"Paris\"}",
                "{label}"
            );
            assert_eq!(content.as_deref(), residual, "{label}");
        }
        // Two Mistral v11 calls in a row.
        let (_, calls) = extract_tool_calls(
            "[TOOL_CALLS]get_weather[ARGS]{\"city\": \"Paris\"}[TOOL_CALLS]get_weather[ARGS]{\"city\": \"Rome\"}",
            &tools,
            &auto,
        );
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].function.arguments, "{\"city\":\"Rome\"}");
    }

    /// PC-NXDB-43-1: Qwen2.5-Coder-7B wrote `<tools>{call}</tools>` (the tag of its template's tool list).
    #[test]
    fn tools_tag_wrapped_call_is_parsed_and_checked() {
        let tools = sample_tools();
        let auto = NormalizedToolChoice::Auto;
        let (content, calls) = extract_tool_calls(
            "<tools>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Paris\"}}</tools>",
            &tools,
            &auto,
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "get_weather");
        assert_eq!(calls[0].function.arguments, "{\"city\":\"Paris\"}");
        assert_eq!(content, None);
        // Text before is kept; an undeclared name or prose inside the tag is not a call.
        let (content, calls) = extract_tool_calls(
            "Checking.\n<tools>[{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Rome\"}}]</tools>",
            &tools,
            &auto,
        );
        assert_eq!((calls.len(), content.as_deref()), (1, Some("Checking.")));
        for text in [
            "<tools>{\"name\":\"rm_rf\",\"arguments\":{}}</tools>",
            "<tools>I have no tool for that.</tools>",
            "<tools>{\"name\":\"get_weather\"",
        ] {
            let (content, calls) = extract_tool_calls(text, &tools, &auto);
            assert!(calls.is_empty(), "{text}");
            assert_eq!(content.as_deref(), Some(text));
        }
    }

    /// NRT-6: native syntax still goes through the allow-list, the schema and tool_choice (OWASP LLM07).
    #[test]
    fn native_family_calls_are_refused_when_not_allowed() {
        let tools = sample_tools();
        let auto = NormalizedToolChoice::Auto;
        for text in [
            "[TOOL_CALLS]delete_files[ARGS]{\"path\": \"/\"}",
            "<function=get_weather>{\"town\": \"Paris\"}</function>",
            "to=functions.get_weather <|message|>{\"city\": 3}<|call|>",
            "<|python_tag|>{\"name\": \"rm\", \"parameters\": {}}",
            "[TOOL_CALLS] [{\"name\": \"get_weather\", \"arguments\": {\"city\": \"Paris\"",
        ] {
            let (content, calls) = extract_tool_calls(text, &tools, &auto);
            assert!(calls.is_empty(), "{text}");
            assert_eq!(
                content.as_deref(),
                Some(text),
                "refused output stays as text"
            );
        }
        let named = NormalizedToolChoice::Named("other".into());
        let (_, calls) = extract_tool_calls(
            "[TOOL_CALLS]get_weather[ARGS]{\"city\": \"Paris\"}",
            &tools,
            &named,
        );
        assert!(calls.is_empty());
        // More markers than the per-turn cap stop at the cap.
        let many = "[TOOL_CALLS]get_weather[ARGS]{\"city\": \"x\"}".repeat(40);
        let (_, calls) = extract_tool_calls(&many, &tools, &auto);
        assert_eq!(calls.len(), MAX_TOOL_CALLS_PER_TURN);
    }

    /// NRT-6: history tool calls render in the Hermes form, round-trip through the extractor, and bad entries fail.
    #[test]
    fn history_tool_calls_render_and_round_trip() {
        let calls = vec![
            serde_json::json!({"id": "call_1", "type": "function",
                "function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"}}),
            serde_json::json!({"id": "call_2", "type": "function",
                "function": {"name": "get_weather", "arguments": {"city": "Rome"}}}),
        ];
        let text = render_history_tool_calls(&calls).unwrap();
        assert_eq!(
            text,
            "<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {\"city\": \"Paris\"}}\n</tool_call>\n<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {\"city\": \"Rome\"}}\n</tool_call>"
        );
        let (content, back) =
            extract_tool_calls(&text, &sample_tools(), &NormalizedToolChoice::Auto);
        assert!(content.is_none());
        assert_eq!(back.len(), 2);
        for bad in [
            serde_json::json!({"function": {"name": "a b", "arguments": "{}"}}),
            serde_json::json!({"function": {"name": "x", "arguments": "[1]"}}),
            serde_json::json!({"function": {"name": "x", "arguments": "not json"}}),
            serde_json::json!({"function": {"name": "x", "arguments": "a".repeat(MAX_HISTORY_ARGUMENT_BYTES + 1)}}),
            serde_json::json!({"name": "x"}),
        ] {
            assert!(render_history_tool_calls(&[bad]).is_err());
        }
        // The Mistral renderer reads the same text back into (name, arguments) pairs.
        let (lead, pairs) = split_rendered_history_calls(&text);
        assert_eq!(lead, "");
        assert_eq!(
            pairs,
            vec![
                (
                    "get_weather".to_string(),
                    "{\"city\": \"Paris\"}".to_string()
                ),
                (
                    "get_weather".to_string(),
                    "{\"city\": \"Rome\"}".to_string()
                ),
            ]
        );
        let with_text = format!("Checking.\n{text}");
        assert_eq!(split_rendered_history_calls(&with_text).0, "Checking.");
        // Anything after the calls, or a broken block, keeps the whole text as text.
        assert!(split_rendered_history_calls(&format!("{text}\nmore"))
            .1
            .is_empty());
        assert!(
            split_rendered_history_calls("<tool_call>\n{\"name\": \"x\"")
                .1
                .is_empty()
        );
        let too_many = vec![calls[0].clone(); MAX_TOOL_CALLS_PER_TURN + 1];
        assert!(render_history_tool_calls(&too_many).is_err());
    }
}
