// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/failure_gate.rs
// Purpose: CAP-291 negative failure-memory blocker. When a tool call fails, the
//          proxy's existing `FailureMemory` records (session, tool, canonical args
//          hash) -> error. Before the next call runs, this stage looks the exact call
//          up; an identical repeat is refused BEFORE execution with a corrective hint
//          (what failed last time, how many times, and concrete advice for changing
//          the call). A call with different arguments passes, so the model can recover.
//          `check_call` runs the MCP-NX pre-execution gate (gate.rs) and then this
//          stage, so a gated call is blocked with stage name `failure_memory`.
// Inputs:  untrusted tool calls and untrusted tool error text.
// Outputs: `CorrectiveHint` (sanitized), `GateVerdict` or `GateRefusal`.
// Security controls:
//   - CWE-400 / CWE-834: stops runaway retry loops against a broken tool.
//   - CWE-209 / CWE-532: the error text shown back is redacted (nexus-mesh scrubber),
//     stripped of control characters and capped at 240 characters.
//   - NIST SI-11 (error handling), SI-10 (the hash covers the canonical arguments,
//     so key order or whitespace cannot dodge the block).
// Dependencies: crate::failure_memory (existing F-13 store), crate::cache canonical
//   hashing, nexus-store (Error task nodes), nexus-mesh scrubber, sibling gate module.
// =============================================================================

use super::gate::{self, GateCtx, GateRefusal, GateVerdict, ToolCall};
use super::McpNxError;
use crate::cache::compute_canonical_args_hash;
use crate::failure_memory::FailureMemory;
use nexus_store::NexusStore;
use serde_json::{json, Value};

/// Longest error excerpt echoed back to the model.
pub const MAX_HINT_ERROR_CHARS: usize = 240;

/// The corrective hint returned instead of running a known-bad call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrectiveHint {
    /// Tool id.
    pub tool: String,
    /// How many times this exact call already failed.
    pub failures: usize,
    /// Sanitized excerpt of the last error.
    pub last_error: String,
    /// Error class used to pick the advice.
    pub class: &'static str,
    /// Concrete next steps.
    pub advice: Vec<String>,
}

impl CorrectiveHint {
    /// JSON shape returned to the model as the tool result.
    pub fn to_json(&self) -> Value {
        json!({"type": "blocked_repeat_failure", "tool": self.tool, "failures": self.failures,
               "last_error": self.last_error, "class": self.class, "advice": self.advice})
    }
}

/// Removes control characters, redacts secrets and caps the length.
pub fn sanitize_error(raw: &str) -> String {
    // SECURITY: the mesh egress scrubber redacts secrets, home paths and trojan unicode;
    // if anything still trips it the text is withheld entirely (fail closed, CWE-532).
    let red = match nexus_mesh::scrubber::scrub(
        raw,
        nexus_mesh::scrubber::ItemKind::Text,
        &nexus_mesh::scrubber::Policy::default(),
    ) {
        Ok((s, _)) => s,
        Err(_) => "[error text withheld]".to_string(),
    };
    // SECURITY: no control characters (log / prompt injection, CWE-117) and a hard cap.
    red.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_HINT_ERROR_CHARS)
        .collect()
}

/// Classifies an error and returns advice for changing the call.
pub fn advise(tool: &str, error: &str) -> (&'static str, Vec<String>) {
    let e = error.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| e.contains(w));
    if has(&["no such file", "not found", "enoent", "does not exist"]) {
        ("not_found", vec![
            "The target does not exist. List the parent directory or search first, then call again with a path that exists.".into(),
            format!("Do not call {tool} again with the same path."),
        ])
    } else if has(&[
        "permission denied",
        "eacces",
        "forbidden",
        "not allowed",
        "outside the root",
    ]) {
        ("permission", vec![
            "The target is outside what this tool may touch. Pick a path inside the workspace root or ask the person for access.".into(),
        ])
    } else if has(&["required", "missing", "schema", "invalid argument", "type"]) {
        ("arguments", vec![
            format!("The arguments do not match {tool}'s schema. Expand its schema and supply every required field with the right type."),
        ])
    } else if has(&["timeout", "timed out", "deadline"]) {
        ("timeout", vec![
            "The call ran out of time. Narrow the input (smaller range, fewer files) or use a cheaper tool.".into(),
        ])
    } else if has(&["rate limit", "429", "too many"]) {
        (
            "rate_limited",
            vec![
                "The server is rate limiting. Wait or use cached results instead of retrying now."
                    .into(),
            ],
        )
    } else {
        ("other", vec![
            format!("The same call to {tool} already failed. Change the arguments or use a different tool; an identical retry will not succeed."),
        ])
    }
}

/// Failure-memory stage over the shared `FailureMemory`.
pub struct FailureGate<'a> {
    /// The proxy's failure store.
    pub memory: &'a FailureMemory,
}

impl<'a> FailureGate<'a> {
    /// New stage.
    pub fn new(memory: &'a FailureMemory) -> Self {
        Self { memory }
    }

    /// Returns a hint when `(session, tool, args)` already failed.
    pub fn check(&self, session: &str, tool: &str, args: &Value) -> Option<CorrectiveHint> {
        let h = compute_canonical_args_hash(args);
        let rec = self.memory.get_failure(session, tool, &h)?;
        let last_error = sanitize_error(&rec.last_error);
        let (class, advice) = advise(tool, &rec.last_error);
        Some(CorrectiveHint {
            tool: tool.to_string(),
            failures: rec.failure_count,
            last_error,
            class,
            advice,
        })
    }

    /// Records a failed execution (also writes an `Error` task node).
    pub fn record(&self, session: &str, tool: &str, args: &Value, error: &str, store: &NexusStore) {
        let h = compute_canonical_args_hash(args);
        self.memory
            .record_failure(session, tool, &h, &sanitize_error(error), store);
    }
}

/// Runs the pre-execution gate and then the failure-memory stage.
///
/// # Errors
/// Any gate refusal; or stage `failure_memory` with the hint JSON as the message.
pub fn check_call(
    ctx: &GateCtx<'_>,
    call: &ToolCall,
    session: &str,
    failures: &FailureGate<'_>,
) -> std::result::Result<GateVerdict, GateRefusal> {
    let v = gate::check(ctx, call)?;
    // The lookup uses the RESOLVED arguments, so `$ref` spelling cannot dodge the block.
    if let Some(hint) = failures.check(session, &v.tool_id, &v.args) {
        return Err(GateRefusal {
            stage: "failure_memory",
            error: McpNxError::Refused(hint.to_json().to_string()),
        });
    }
    Ok(v)
}
