// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/exec_gate.rs
// Purpose: Opt-in per-call approval for POST /nexus/tools/execute (P2P-AI-IDE HX-17).
//          Off unless NEXUS_MCP_NX_EXEC=1. When on, the server decides by the TRUSTED side-effect
//          level (never the request's):
//            readonly    -> proceeds;
//            write       -> needs a signed one-shot approval card (halts, returns the card);
//            destructive -> refused (403) unless NEXUS_MCP_NX_ALLOW_DESTRUCTIVE=1, and then it
//                           also needs the approval card.
//          The card (approval::ApprovalGate, HMAC-SHA256) binds tool, level, SHA-256 of the
//          canonical args and an expiry; it is single use. The HMAC key is random per process
//          (CSPRNG), never configurable or logged. Every decision is appended to a hash-chained,
//          bounded audit log (SHA-256), in addition to the tool_gate/guardrail budgets.
// Inputs:  tool id, trusted level, args, optional approval card JSON (untrusted).
// Outputs: ExecDecision; audit entries (no argument values, only the args hash).
// Security controls: NIST CM-7 / AC-3 / AC-6, CWE-345 / CWE-294 / CWE-208 (via approval.rs),
//          CWE-400 (audit cap), CWE-532 (no args in the log), NIST AU-9 / AU-10 (hash chain).
// Dependencies: ring, getrandom (already used by approval.rs).
// =============================================================================

use super::approval::{ApprovalCard, ApprovalGate, Decision};
use super::catalog::{ToolSource, ToolSpec};
use serde_json::{json, Value};
use std::sync::{Mutex, OnceLock};

/// Env flag that turns the execute-path approval on.
pub const ENABLE_ENV: &str = "NEXUS_MCP_NX_EXEC";
/// Env flag that lets destructive tools be approved at all (otherwise refused).
pub const ALLOW_DESTRUCTIVE_ENV: &str = "NEXUS_MCP_NX_ALLOW_DESTRUCTIVE";
/// Approval card lifetime.
pub const CARD_TTL_MS: u64 = 5 * 60 * 1000;
/// Most audit entries kept (oldest dropped; the chain head keeps verifying the rest).
pub const MAX_AUDIT: usize = 10_000;

fn flag(name: &str) -> bool {
    matches!(
        std::env::var(name).as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

/// True when the operator switched the gate on.
pub fn enabled() -> bool {
    flag(ENABLE_ENV)
}

/// What the route must do.
#[derive(Debug, Clone, PartialEq)]
pub enum ExecDecision {
    /// Run the tool now.
    Proceed,
    /// Halt; show this card to the person and resubmit the same call with it.
    NeedsApproval(Value),
    /// Refuse (HTTP 403) with a fixed code and message.
    Deny { code: &'static str, message: String },
}

/// One audit entry.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub ts_ms: u64,
    pub session: String,
    pub tool: String,
    pub level: String,
    pub outcome: &'static str,
    pub prev: String,
    pub hash: String,
}

struct State {
    gate: Option<ApprovalGate>,
    audit: Vec<AuditEntry>,
}

fn state() -> &'static Mutex<State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| {
        let mut key = [0u8; 32];
        // SECURITY: per-process CSPRNG key; if the RNG fails the gate stays None and denies everything.
        let gate = getrandom::getrandom(&mut key)
            .ok()
            .and_then(|_| ApprovalGate::new(&key, true, CARD_TTL_MS).ok());
        Mutex::new(State {
            gate,
            audit: Vec::new(),
        })
    })
}

fn sha_hex(s: &str) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, s.as_bytes()).as_ref())
}

fn record(
    st: &mut State,
    ts_ms: u64,
    session: &str,
    tool: &str,
    level: &str,
    outcome: &'static str,
) {
    let prev = st
        .audit
        .last()
        .map(|e| e.hash.clone())
        .unwrap_or_else(|| "0".repeat(64));
    // SECURITY: session/tool are length-capped so one entry cannot grow without bound (CWE-400);
    // no argument values are logged (CWE-532).
    let cap = |s: &str| s.chars().take(128).collect::<String>();
    let (session, tool) = (cap(session), cap(tool));
    let hash = sha_hex(&format!(
        "{prev}|{ts_ms}|{session}|{tool}|{level}|{outcome}"
    ));
    if st.audit.len() >= MAX_AUDIT {
        st.audit.remove(0);
    }
    st.audit.push(AuditEntry {
        ts_ms,
        session,
        tool,
        level: level.to_string(),
        outcome,
        prev,
        hash,
    });
}

/// Number of audit entries (tests / a future read route).
pub fn audit_len() -> usize {
    state().lock().map(|s| s.audit.len()).unwrap_or(0)
}

/// Audit entries for a tool id, newest last.
pub fn audit_for(tool: &str) -> Vec<AuditEntry> {
    state()
        .lock()
        .map(|s| s.audit.iter().filter(|e| e.tool == tool).cloned().collect())
        .unwrap_or_default()
}

/// Checks the chain links (each entry's `prev` is the one before's `hash`, hashes recompute).
pub fn audit_chain_ok() -> bool {
    let Ok(s) = state().lock() else { return false };
    s.audit.windows(2).all(|w| w[1].prev == w[0].hash)
        && s.audit.iter().all(|e| {
            e.hash
                == sha_hex(&format!(
                    "{}|{}|{}|{}|{}|{}",
                    e.prev, e.ts_ms, e.session, e.tool, e.level, e.outcome
                ))
        })
}

/// Decides one call. `level` MUST be the trusted level (registry/policy), never the request's.
pub fn decide(
    session: &str,
    tool: &str,
    level: &str,
    args: &Value,
    card: Option<&Value>,
    now_ms: u64,
) -> ExecDecision {
    let mut guard = match state().lock() {
        Ok(g) => g,
        Err(_) => {
            return ExecDecision::Deny {
                code: "gate_unavailable",
                message: "approval gate unavailable".into(),
            }
        }
    };
    let st = &mut *guard;
    let (server, name) = tool.split_once(':').unwrap_or(("local", tool));
    let spec = ToolSpec {
        server: server.into(),
        name: name.into(),
        description: String::new(),
        input_schema: json!({"type": "object"}),
        side_effect: level.into(),
        source: ToolSource::Native,
    };
    let (decision, outcome): (ExecDecision, &'static str) = match level {
        "readonly" => (ExecDecision::Proceed, "allowed_readonly"),
        "write" | "destructive" => {
            if level == "destructive" && !flag(ALLOW_DESTRUCTIVE_ENV) {
                (
                    ExecDecision::Deny {
                        code: "destructive_refused",
                        message: "destructive tools are refused; the operator has not opted in"
                            .into(),
                    },
                    "refused_destructive",
                )
            } else if let Some(gate) = st.gate.as_mut() {
                match card {
                    None => match gate.check(&spec, args, now_ms) {
                        Ok(Decision::NeedsApproval(c)) => (
                            ExecDecision::NeedsApproval(c.to_json()),
                            "approval_requested",
                        ),
                        Ok(Decision::Run { .. }) => (ExecDecision::Proceed, "allowed"),
                        Err(_) => (
                            ExecDecision::Deny {
                                code: "gate_error",
                                message: "approval gate error".into(),
                            },
                            "gate_error",
                        ),
                    },
                    Some(cj) => match ApprovalCard::from_json(cj)
                        .and_then(|c| gate.approve(&c, &spec, args, now_ms))
                    {
                        Ok(()) => (ExecDecision::Proceed, "approved"),
                        // SECURITY: fixed message; never echo the card or args (CWE-209).
                        Err(_) => (
                            ExecDecision::Deny {
                                code: "approval_invalid",
                                message:
                                    "approval card invalid, expired, used or for a different call"
                                        .into(),
                            },
                            "approval_rejected",
                        ),
                    },
                }
            } else {
                (
                    ExecDecision::Deny {
                        code: "gate_unavailable",
                        message: "approval gate unavailable".into(),
                    },
                    "gate_unavailable",
                )
            }
        }
        // Unknown level fails closed (NIST AC-3).
        _ => (
            ExecDecision::Deny {
                code: "unknown_level",
                message: "tool side-effect level unknown".into(),
            },
            "refused_unknown_level",
        ),
    };
    record(st, now_ms, session, tool, level, outcome);
    decision
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_proceeds() {
        assert_eq!(
            decide("s", "ex_ro:read", "readonly", &json!({}), None, 1),
            ExecDecision::Proceed
        );
    }

    #[test]
    fn destructive_refused_without_opt_in() {
        std::env::remove_var(ALLOW_DESTRUCTIVE_ENV);
        assert!(matches!(
            decide("s", "ex_d:rm", "destructive", &json!({}), None, 1),
            ExecDecision::Deny {
                code: "destructive_refused",
                ..
            }
        ));
    }

    #[test]
    fn write_needs_card_then_runs_once() {
        let args = json!({"p": 1});
        let c = match decide("s", "ex_w:put", "write", &args, None, 10) {
            ExecDecision::NeedsApproval(c) => c,
            o => panic!("{o:?}"),
        };
        // different args -> rejected, and it does not burn the card
        assert!(matches!(
            decide("s", "ex_w:put", "write", &json!({"p": 2}), Some(&c), 11),
            ExecDecision::Deny {
                code: "approval_invalid",
                ..
            }
        ));
        assert_eq!(
            decide("s", "ex_w:put", "write", &args, Some(&c), 12),
            ExecDecision::Proceed
        );
        // replay
        assert!(matches!(
            decide("s", "ex_w:put", "write", &args, Some(&c), 13),
            ExecDecision::Deny { .. }
        ));
        // expiry
        let c2 = match decide("s", "ex_w:put", "write", &args, None, 20) {
            ExecDecision::NeedsApproval(c) => c,
            o => panic!("{o:?}"),
        };
        assert!(matches!(
            decide(
                "s",
                "ex_w:put",
                "write",
                &args,
                Some(&c2),
                20 + CARD_TTL_MS + 1
            ),
            ExecDecision::Deny { .. }
        ));
        // forged signature
        let mut c3 = match decide("s", "ex_w:put", "write", &args, None, 30) {
            ExecDecision::NeedsApproval(c) => c,
            o => panic!("{o:?}"),
        };
        c3["signature"] = json!("00".repeat(32));
        assert!(matches!(
            decide("s", "ex_w:put", "write", &args, Some(&c3), 31),
            ExecDecision::Deny { .. }
        ));
        assert!(audit_len() >= 6 && audit_chain_ok());
    }

    #[test]
    fn unknown_level_fails_closed() {
        assert!(matches!(
            decide("s", "ex_u:x", "bogus", &json!({}), None, 1),
            ExecDecision::Deny {
                code: "unknown_level",
                ..
            }
        ));
    }
}
