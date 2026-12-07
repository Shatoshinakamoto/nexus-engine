// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/gate.rs
// Purpose: The deterministic pre-execution gate for MCP-NX tool calls (profile rows
//          "Deterministic Pre-Execution Verifier Invariant Gate", CAP-1331..1335).
//          Every call passes the same checks in the same order, with no clock and no
//          randomness, so the same inputs always give the same verdict:
//            1. name resolution in the namespaced registry               (CAP-303)
//            2. fail-closed allow-list                                   (CAP-286)
//            3. the tool's full schema was expanded this turn            (CAP-1332)
//            4. schema pin matches (no rug pull)                         (CAP-1333)
//            5. binary handles exist and still hash to their handle      (CAP-1331)
//               and `$ref` arguments resolve from stored artifacts       (CAP-1335)
//            6. resolved arguments validate against the input schema
//               with the depth-16 Verifier                               (CAP-1334)
//            7. the taint guard allows the privilege level               (CAP-299)
// Inputs:  a model tool call (untrusted) and the session's MCP-NX state.
// Outputs: `GateVerdict` (tool id, resolved args, handles used) or a refusal.
// Security controls: NIST SI-10 (input validation), AC-3 (enforcement), CWE-20, CWE-345,
//   OWASP LLM01/LLM08. Fail closed: any check error refuses the call.
// Dependencies: sibling modules, crate::verifier::Verifier.
// =============================================================================

use super::catalog::{AllowPolicy, LazyExpansion, ToolRegistry};
use super::pinning::PinStore;
use super::pipe::{PipeBroker, Privilege, TaintGuard};
use super::{McpNxError, Result};
use crate::verifier::Verifier;
use serde_json::Value;

/// Session state the gate reads.
pub struct GateCtx<'a> {
    /// Namespaced registry.
    pub registry: &'a ToolRegistry,
    /// Allow-list.
    pub allow: &'a AllowPolicy,
    /// Schemas expanded this turn.
    pub lazy: &'a LazyExpansion,
    /// Operator pins.
    pub pins: &'a PinStore,
    /// Artifact store.
    pub broker: &'a PipeBroker,
    /// Taint state.
    pub taint: &'a TaintGuard,
}

/// A tool call as the model emitted it.
#[derive(Debug, Clone)]
pub struct ToolCall {
    /// `server:tool`, alias or bare name.
    pub name: String,
    /// Arguments (may contain `{"$ref": ...}`).
    pub args: Value,
    /// Binary artifact handles passed in a `nexus-binary-v1` frame.
    pub binary_handles: Vec<String>,
}

/// An admitted call.
#[derive(Debug, Clone, PartialEq)]
pub struct GateVerdict {
    /// Resolved `server:tool`.
    pub tool_id: String,
    /// Arguments after `$ref` resolution.
    pub args: Value,
    /// Every artifact handle the call depends on.
    pub handles: Vec<String>,
}

/// A refusal with the name of the check that refused (stable names for audit logs):
/// `resolve`, `allow`, `lazy`, `pin`, `binary`, `pipe`, `schema`, `taint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRefusal {
    /// Check name.
    pub stage: &'static str,
    /// Underlying error.
    pub error: McpNxError,
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} check: {}", self.stage, self.error)
    }
}

fn at<T>(stage: &'static str, r: Result<T>) -> std::result::Result<T, GateRefusal> {
    r.map_err(|error| GateRefusal { stage, error })
}

/// Runs the gate.
pub fn check(ctx: &GateCtx<'_>, call: &ToolCall) -> std::result::Result<GateVerdict, GateRefusal> {
    let spec = at("resolve", ctx.registry.resolve(&call.name))?;
    let id = spec.id();
    at("allow", ctx.allow.check(&id))?;
    if !ctx.lazy.is_expanded(&id) {
        return at(
            "lazy",
            Err(McpNxError::Refused(format!(
                "schema of {id} was not expanded this turn"
            ))),
        );
    }
    at("pin", ctx.pins.check(spec))?;
    for h in &call.binary_handles {
        if !ctx.broker.verify(h) {
            return at(
                "binary",
                Err(McpNxError::Integrity(
                    "binary artifact handle missing or changed".into(),
                )),
            );
        }
    }
    let (args, mut handles) = at("pipe", ctx.broker.resolve_args(&call.args))?;
    handles.extend(call.binary_handles.iter().cloned());
    handles.sort();
    handles.dedup();
    let schema = serde_json::json!({"inputSchema": spec.input_schema}).to_string();
    at(
        "schema",
        Verifier::new()
            .validate_args_against_schema(&args, &schema)
            .map_err(|e| McpNxError::Refused(e.to_string())),
    )?;
    let privilege = match spec.side_effect.as_str() {
        "readonly" => Privilege::Readonly,
        "destructive" => Privilege::Destructive,
        _ => Privilege::Write,
    };
    at(
        "taint",
        ctx.taint.authorize(ctx.broker, privilege, &handles),
    )?;
    Ok(GateVerdict {
        tool_id: id,
        args,
        handles,
    })
}
