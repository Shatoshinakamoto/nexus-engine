// =============================================================================
// File: crates/nexus-p2p-profile/src/tools.rs
// Purpose: P2P-AI universal sandbox OS-prefixed tool-name bijection (`NX-P3`),
//          per-stage request ToolCard compilation and filtering (`NX-P4`), and
//          256-byte OS-aware tool description preservation (`NX-P6`).
// Inputs/Outputs: Accepts untrusted JSON `tools` arrays and optional `p2p.stage`
//                 objects (`{id, copies}`) from P2P-AI gateway/node chat calls;
//                 emits exact `server:tool` <-> `<copy>.<toolkit>.<tool>` IDs,
//                 stage-filtered tool arrays, and compact in-memory ToolCard
//                 engram lines without touching persistent SQLite state.
// Trust Boundaries: Remote P2P-AI node / gateway JSON request bodies.
// Security Controls:
//   - CWE-706 (Use of Incorrectly-Resolved Name): `p2p_tool_to_nexus_id` and
//     `nexus_id_to_p2p_tool` form an exact bijection on `<copy>.<toolkit>.<tool>`
//     for known copies (`universal`, `linux`, `windows`, `macos`, `gateway`) and
//     pass unknown prefixes through byte-identical without rewriting.
//   - CWE-20 (Improper Input Validation): `parse_p2p_stage` strictly validates
//     `stage.id` (`1..=64` ASCII `[A-Za-z0-9._-]`) and `stage.copies` (`1..=16`
//     copy identifiers), failing closed with `400 Bad Request` on malformed input.
//   - CWE-400 (Resource Exhaustion): Caps request tool list count (`<= 256`) and
//     bounds in-context ToolCard summaries while preserving the first 256 UTF-8
//     bytes of each tool description (`NX-P6`).
//   - CWE-639 (Stateless Isolation): Compiles request ToolCards strictly in
//     memory so one caller's tools never enter SQLite (`ADR-033` `C1`).
// Dependencies: `axum::http::StatusCode`, `serde`, `serde_json`.
// =============================================================================

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical P2P-AI workspace copy prefixes (`ADR-033`, `ADR-035`, `NX-P3`).
pub const KNOWN_P2P_COPIES: &[&str] = &["universal", "linux", "windows", "macos", "gateway"];

/// Maximum number of tools accepted in a single request (`CWE-400`).
pub const MAX_REQUEST_TOOLS: usize = 256;

/// Minimum UTF-8 byte prefix preserved verbatim from every tool description (`NX-P6`).
pub const MIN_PRESERVED_DESCRIPTION_BYTES: usize = 256;

/// Validated `p2p.stage` hint (`{id, copies}`) from a P2P-AI flow turn (`NX-P4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pStageHint {
    /// Flow stage identifier (for example `"edit"`, `"test"`, `"debug"`).
    pub id: String,
    /// Allowed copy prefixes for this stage (for example `["universal"]` or `["linux", "windows"]`).
    pub copies: Vec<String>,
}

/// An in-memory compiled request tool (`NX-P3`, `NX-P4`, `NX-P6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRequestTool {
    /// Exact byte-identical name supplied by the caller (never rewritten, `NX-P3`).
    pub original_name: String,
    /// Mapped `server:tool` identifier (`<copy>.<toolkit>:<tool>` for known copies, else `original_name`).
    pub nexus_id: String,
    /// Detected copy prefix (`Some("linux")`, etc.) when `original_name` starts with a known copy.
    pub copy_prefix: Option<String>,
    /// Compact parameter signature (`read_file(path, encoding?)`).
    pub compact_signature: String,
    /// Tool description preserving at least the first 256 UTF-8 bytes verbatim (`NX-P6`).
    pub preserved_description: String,
    /// Original raw JSON tool object for upstream forwarding without mutating `function.name`.
    pub raw_tool: Value,
}

fn is_valid_toolkit_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_tool_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains(':')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Maps a P2P-AI dotted tool name `<copy>.<toolkit>.<tool>` (with `<copy>` in
/// [`KNOWN_P2P_COPIES`]) one-to-one onto a NEXUS `server:tool` ID
/// (`<copy>.<toolkit>:<tool>`).
///
/// Unknown prefixes, already-qualified `server:tool` IDs, and plain tool names
/// are returned **byte-identical** (`NX-P3`, `CWE-706`).
pub fn p2p_tool_to_nexus_id(name: &str) -> String {
    if name.contains(':') {
        return name.to_string();
    }
    let Some((copy, rest)) = name.split_once('.') else {
        return name.to_string();
    };
    if !KNOWN_P2P_COPIES.contains(&copy) {
        return name.to_string();
    }
    let Some((toolkit, tool)) = rest.split_once('.') else {
        return name.to_string();
    };
    if !is_valid_toolkit_segment(toolkit) || !is_valid_tool_segment(tool) {
        return name.to_string();
    }
    format!("{copy}.{toolkit}:{tool}")
}

/// Exact inverse of [`p2p_tool_to_nexus_id`]: maps `<copy>.<toolkit>:<tool>` back
/// to `<copy>.<toolkit>.<tool>` for known P2P-AI copies, passing everything else
/// through **byte-identical** (`NX-P3`, `CWE-706`).
pub fn nexus_id_to_p2p_tool(id: &str) -> String {
    let Some((server, tool)) = id.split_once(':') else {
        return id.to_string();
    };
    let Some((copy, toolkit)) = server.split_once('.') else {
        return id.to_string();
    };
    if !KNOWN_P2P_COPIES.contains(&copy)
        || !is_valid_toolkit_segment(toolkit)
        || !is_valid_tool_segment(tool)
    {
        return id.to_string();
    }
    format!("{copy}.{toolkit}.{tool}")
}

/// Returns the known P2P-AI copy prefix (`universal`, `linux`, `windows`,
/// `macos`, `gateway`) if `name_or_id` is in `<copy>.<toolkit>.<tool>` or
/// `<copy>.<toolkit>:<tool>` form.
pub fn tool_copy_prefix(name_or_id: &str) -> Option<&str> {
    let (copy, rest) = name_or_id.split_once('.')?;
    if !KNOWN_P2P_COPIES.contains(&copy) {
        return None;
    }
    let (toolkit, tool) = rest.split_once('.').or_else(|| rest.split_once(':'))?;
    if is_valid_toolkit_segment(toolkit) && is_valid_tool_segment(tool) {
        Some(copy)
    } else {
        None
    }
}

/// Preserves at least the first [`MIN_PRESERVED_DESCRIPTION_BYTES`] (`256`) UTF-8
/// bytes of `description` verbatim—never rewriting OS prefixes (`linux:`,
/// `windows:`, `C:\work`)—and truncates cleanly on a UTF-8 scalar boundary only
/// beyond 256 bytes (`NX-P6`).
pub fn preserve_description_prefix_256(description: &str) -> String {
    if description.len() <= MIN_PRESERVED_DESCRIPTION_BYTES {
        return description.to_string();
    }
    // Find the first UTF-8 char boundary >= 256 bytes so the first 256 bytes
    // remain 100% byte-identical (`NX-P6`).
    let mut cut = MIN_PRESERVED_DESCRIPTION_BYTES;
    while cut < description.len() && !description.is_char_boundary(cut) {
        cut += 1;
    }
    let mut out = String::with_capacity(cut + 3);
    out.push_str(&description[..cut]);
    if cut < description.len() {
        out.push('…');
    }
    out
}

/// Parses and validates an optional `p2p` object (`{"stage": {"id": "...", "copies": [...]}}`)
/// from a chat or packer-preview JSON request body (`NX-P4`, `CWE-20`).
pub fn parse_p2p_stage(
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<P2pStageHint>, (StatusCode, &'static str)> {
    let Some(p2p_val) = obj.get("p2p") else {
        return Ok(None);
    };
    if p2p_val.is_null() {
        return Ok(None);
    }
    let Some(p2p_obj) = p2p_val.as_object() else {
        return Err((StatusCode::BAD_REQUEST, "field 'p2p' must be a JSON object"));
    };
    let Some(stage_val) = p2p_obj.get("stage") else {
        return Ok(None);
    };
    if stage_val.is_null() {
        return Ok(None);
    }
    let Some(stage_obj) = stage_val.as_object() else {
        return Err((
            StatusCode::BAD_REQUEST,
            "field 'p2p.stage' must be a JSON object",
        ));
    };

    let Some(id_raw) = stage_obj.get("id").and_then(Value::as_str) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "field 'p2p.stage.id' must be a non-empty string",
        ));
    };
    let id = id_raw.trim();
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "field 'p2p.stage.id' must be 1..=64 ASCII [A-Za-z0-9._-] characters",
        ));
    }

    let Some(copies_arr) = stage_obj.get("copies").and_then(Value::as_array) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "field 'p2p.stage.copies' must be a non-empty array of copy names",
        ));
    };
    if copies_arr.is_empty() || copies_arr.len() > 16 {
        return Err((
            StatusCode::BAD_REQUEST,
            "field 'p2p.stage.copies' must contain 1..=16 copy names",
        ));
    }

    let mut copies = Vec::with_capacity(copies_arr.len());
    for item in copies_arr {
        let Some(c) = item.as_str().map(str::trim) else {
            return Err((
                StatusCode::BAD_REQUEST,
                "each entry in 'p2p.stage.copies' must be a string",
            ));
        };
        if c.is_empty()
            || c.len() > 32
            || !c
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "each entry in 'p2p.stage.copies' must be 1..=32 ASCII [A-Za-z0-9_-] characters",
            ));
        }
        if !copies.iter().any(|existing| existing == c) {
            copies.push(c.to_string());
        }
    }

    Ok(Some(P2pStageHint {
        id: id.to_string(),
        copies,
    }))
}

fn build_compact_signature(fn_name: &str, params: Option<&Value>) -> String {
    let Some(props) = params
        .and_then(Value::as_object)
        .and_then(|o| o.get("properties"))
        .and_then(Value::as_object)
    else {
        return format!("{fn_name}()");
    };
    let required: Vec<&str> = params
        .and_then(Value::as_object)
        .and_then(|o| o.get("required"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut args = Vec::new();
    for (idx, key) in props.keys().enumerate() {
        if idx >= 8 {
            args.push("…".to_string());
            break;
        }
        if required.contains(&key.as_str()) {
            args.push(key.clone());
        } else {
            args.push(format!("{key}?"));
        }
    }
    format!("{fn_name}({})", args.join(", "))
}

fn score_tool_for_query(tool: &CompiledRequestTool, query_lower: &str) -> usize {
    if query_lower.is_empty() {
        return 1;
    }
    let mut score = 1usize;
    let name_lower = tool.original_name.to_ascii_lowercase();
    let desc_lower = tool.preserved_description.to_ascii_lowercase();
    for tok in query_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .filter(|s| s.len() >= 2)
    {
        if name_lower.contains(tok) {
            score = score.saturating_add(5);
        }
        if desc_lower.contains(tok) {
            score = score.saturating_add(2);
        }
    }
    score
}

/// Compiles an untrusted request `tools` JSON array in memory (`CWE-639`),
/// filters by `stage` (`NX-P4`) when provided, ranks top-k tools for
/// `[AVAILABLE_TOOL_ENGRAMS]`, and returns `(engram_lines, filtered_raw_tools)`
/// with every tool name kept byte-identical (`NX-P3`) and the first 256 bytes of
/// every description preserved verbatim (`NX-P6`).
#[allow(clippy::type_complexity)] // the (tools, selected) pair and the HTTP refusal are the whole contract
pub fn compile_and_select_request_tools(
    raw_tools: &[Value],
    stage: Option<&P2pStageHint>,
    active_query: &str,
    top_k: usize,
) -> Result<(Vec<String>, Vec<Value>), (StatusCode, &'static str)> {
    if raw_tools.len() > MAX_REQUEST_TOOLS {
        return Err((
            StatusCode::BAD_REQUEST,
            "request 'tools' array exceeds maximum of 256 tools",
        ));
    }

    let mut compiled = Vec::with_capacity(raw_tools.len());
    for entry in raw_tools {
        let Some(entry_obj) = entry.as_object() else {
            return Err((
                StatusCode::BAD_REQUEST,
                "each entry in 'tools' must be a JSON object",
            ));
        };
        // Support both OpenAI/Ollama `{"type":"function","function":{...}}` and flat `{"name":...}`.
        let fn_obj = entry_obj
            .get("function")
            .and_then(Value::as_object)
            .unwrap_or(entry_obj);

        let Some(name) = fn_obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 192)
        else {
            return Err((
                StatusCode::BAD_REQUEST,
                "each tool in 'tools' must declare a non-empty 'name' (<= 192 bytes)",
            ));
        };

        let copy_prefix = tool_copy_prefix(name).map(str::to_string);
        if let Some(st) = stage {
            // SECURITY (`NX-P4`): When `p2p.stage` is supplied, retain only tools belonging
            // to the stage's allowed copies.
            let allowed = match copy_prefix.as_deref() {
                Some(cp) => st.copies.iter().any(|c| c == cp),
                None => false,
            };
            if !allowed {
                continue;
            }
        }

        let desc = fn_obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let params = fn_obj.get("parameters");

        compiled.push(CompiledRequestTool {
            original_name: name.to_string(),
            nexus_id: p2p_tool_to_nexus_id(name),
            copy_prefix,
            compact_signature: build_compact_signature(name, params),
            preserved_description: preserve_description_prefix_256(desc),
            raw_tool: entry.clone(),
        });
    }

    let filtered_raw_tools: Vec<Value> = compiled.iter().map(|c| c.raw_tool.clone()).collect();

    let query_lower = active_query.to_ascii_lowercase();
    let mut indexed: Vec<(usize, usize)> = compiled
        .iter()
        .enumerate()
        .map(|(idx, c)| (idx, score_tool_for_query(c, &query_lower)))
        .collect();
    indexed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let limit = top_k.max(1);
    let mut selected_indices: Vec<usize> = indexed
        .into_iter()
        .take(limit)
        .map(|(idx, _)| idx)
        .collect();
    selected_indices.sort_unstable();

    let mut engram_lines = Vec::with_capacity(selected_indices.len());
    for idx in selected_indices {
        let t = &compiled[idx];
        engram_lines.push(format!(
            "- [RequestTool id={} name={}]: {} — {}",
            t.nexus_id, t.original_name, t.compact_signature, t.preserved_description
        ));
    }

    Ok((engram_lines, filtered_raw_tools))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nx_p3_os_prefixed_names_roundtrip_byte_identical() {
        let cases = [
            (
                "universal.filesystem.read_file",
                "universal.filesystem:read_file",
            ),
            ("linux.build.run", "linux.build:run"),
            (
                "windows.filesystem.write_file",
                "windows.filesystem:write_file",
            ),
            ("macos.xcode.test_target", "macos.xcode:test_target"),
            ("gateway.drafts.sync_line", "gateway.drafts:sync_line"),
            ("linux.lsp.goto.definition", "linux.lsp:goto.definition"),
        ];
        for (p2p, nexus) in cases {
            assert_eq!(p2p_tool_to_nexus_id(p2p), nexus);
            assert_eq!(nexus_id_to_p2p_tool(nexus), p2p);
        }

        // Unknown prefixes and plain names pass through byte-identical, never rewritten.
        for untouched in [
            "acme.custom.tool",
            "freebsd.pkg.install",
            "plain_tool",
            "filesystem:read_file",
            "UPPER.filesystem.read_file",
        ] {
            assert_eq!(p2p_tool_to_nexus_id(untouched), untouched);
            assert_eq!(nexus_id_to_p2p_tool(untouched), untouched);
        }
    }

    #[test]
    fn nx_p6_preserves_first_256_bytes_and_os_prefix() {
        let short = r"windows: Windows 11, C:\work — Write UTF-8 text to workspace file";
        assert_eq!(preserve_description_prefix_256(short), short);

        let prefix_256 = format!(
            "linux: Debian 12, /work — {}",
            "A".repeat(256 - "linux: Debian 12, /work — ".len())
        );
        assert_eq!(prefix_256.len(), 256);
        let long = format!("{prefix_256}EXTRA_TAIL_THAT_CAN_BE_SUMMARIZED");
        let preserved = preserve_description_prefix_256(&long);
        assert!(preserved.starts_with(&prefix_256));
        assert_eq!(&preserved.as_bytes()[..256], &long.as_bytes()[..256]);
    }

    #[test]
    fn nx_p4_stage_filters_four_copy_tools_to_active_stage() {
        let mut tools = Vec::new();
        for copy in ["universal", "linux", "windows", "macos"] {
            for tool in [
                "read_file",
                "write_file",
                "list_dir",
                "search",
                "build",
                "lint",
            ] {
                tools.push(json!({
                    "type": "function",
                    "function": {
                        "name": format!("{copy}.workspace.{tool}"),
                        "description": format!("{copy}: Execute {tool} in {copy} workspace copy"),
                        "parameters": {
                            "type": "object",
                            "properties": { "path": { "type": "string" } },
                            "required": ["path"]
                        }
                    }
                }));
            }
        }
        assert_eq!(tools.len(), 24);

        let stage = P2pStageHint {
            id: "edit".into(),
            copies: vec!["universal".into()],
        };
        let (engrams, filtered) =
            compile_and_select_request_tools(&tools, Some(&stage), "read_file", 5).unwrap();
        assert_eq!(filtered.len(), 6);
        assert!(engrams.len() <= 5);
        for t in &filtered {
            let nm = t["function"]["name"].as_str().unwrap();
            assert!(nm.starts_with("universal.workspace."), "unexpected {nm}");
        }
    }
}
