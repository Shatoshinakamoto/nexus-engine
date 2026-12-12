// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/cards.rs
// Purpose: Server side of the NEXUS Desktop graphical tool cards (CAP-292 and its profile
//          rows): stage a tool result as an `art_<hash12>` artifact and wrap it in a
//          `nexus-binary-v1` Artifact frame whose header names the tool, the handle and the
//          card kind the desktop will draw (claude-ui/src/shared/tool-cards.ts `cardFor`
//          makes the same decision from the payload; `card_kind` here is its Rust twin so
//          the server can count, rate-limit and canary-check card production).
//            diff   {path?, before, after} or an overlay preview
//            table  {columns, rows} or an array of flat objects
//            flame  folded stacks "a;b;c 12" (or header format=folded)
//            dag    {nodes:[{id}], edges:[{from,to}]}
//            json   anything else
// Inputs:  untrusted tool output bytes.
// Outputs: frame bytes (tool output is never interpreted beyond JSON shape checks).
// Security controls: CWE-400 (payload cap via frame::encode and the broker), CWE-345
//   (frame digest + content-addressed handle), CWE-20 (shape checks only, no eval).
// Dependencies: serde_json; sibling frame/pipe/telemetry modules.
// =============================================================================

use super::catalog::valid_tool_id;
use super::frame::{self, FrameKind};
use super::pipe::PipeBroker;
use super::telemetry::{self, MetricKind};
use super::{McpNxError, Result};
use serde_json::{json, Value};

/// Card kinds the desktop draws.
pub const CARD_KINDS: [&str; 5] = ["diff", "table", "flame", "dag", "json"];

fn folded(text: &str) -> bool {
    let mut n = 0;
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        let Some((stack, count)) = l.rsplit_once(' ') else {
            return false;
        };
        if stack.is_empty() || count.parse::<u64>().is_err() {
            return false;
        }
        n += 1;
    }
    n > 0
}

/// Which card the desktop draws for this payload (Rust twin of `cardFor`).
pub fn card_kind(payload: &[u8], header_format: Option<&str>) -> &'static str {
    if header_format == Some("folded") {
        return "flame";
    }
    let Ok(v) = serde_json::from_slice::<Value>(payload) else {
        return match std::str::from_utf8(payload) {
            Ok(t) if folded(t) => "flame",
            _ => "json",
        };
    };
    let is_str = |k: &str| v.get(k).is_some_and(Value::is_string);
    if is_str("before") && is_str("after") {
        return "diff";
    }
    if v.get("columns").is_some_and(Value::is_array) && v.get("rows").is_some_and(Value::is_array) {
        return "table";
    }
    if let Some(a) = v.as_array() {
        if !a.is_empty()
            && a.iter().all(|r| {
                r.as_object()
                    .is_some_and(|o| o.values().all(|x| !x.is_object() && !x.is_array()))
            })
        {
            return "table";
        }
    }
    if v.get("nodes").is_some_and(Value::is_array) && v.get("edges").is_some_and(Value::is_array) {
        return "dag";
    }
    "json"
}

/// Stages `payload` and returns the card frame the desktop renders.
///
/// # Errors
/// `Invalid` for a bad tool id; broker / frame limits.
pub fn card_frame(
    broker: &mut PipeBroker,
    tool: &str,
    payload: Vec<u8>,
    format: Option<&str>,
) -> Result<Vec<u8>> {
    if !valid_tool_id(tool) {
        return Err(McpNxError::Invalid("tool id".into()));
    }
    let kind = card_kind(&payload, format);
    let bytes = payload.len();
    let handle = broker.stage(tool, payload.clone(), true)?;
    let mut header = json!({"tool": tool, "handle": handle, "card": kind});
    if let Some(f) = format {
        header["format"] = json!(f);
    }
    let f = frame::encode(FrameKind::Artifact, &header, &payload, true)?;
    telemetry::emit(
        "mcp_nx.cards",
        kind,
        MetricKind::Progress,
        bytes as f64,
        Some(bytes as f64),
        true,
    );
    Ok(f)
}
