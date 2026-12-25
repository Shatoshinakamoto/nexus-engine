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
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Env flag that turns the execute-path approval on.
pub const ENABLE_ENV: &str = "NEXUS_MCP_NX_EXEC";
/// Env flag that lets destructive tools be approved at all (otherwise refused).
pub const ALLOW_DESTRUCTIVE_ENV: &str = "NEXUS_MCP_NX_ALLOW_DESTRUCTIVE";
/// Separate shell-only secret required to list/approve/decline pending MCP-NX cards (NIST AC-5, CWE-306).
pub const APPROVER_TOKEN_ENV: &str = "NEXUS_MCP_NX_APPROVER_TOKEN";
/// Approval card lifetime.
pub const CARD_TTL_MS: u64 = 5 * 60 * 1000;
/// Most pending approval cards retained at once (matches gateway MAX_PENDING, CWE-400).
pub const MAX_PENDING: usize = 16;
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

/// True when a separate shell-only approver token is configured (NTI-103, NIST AC-5).
/// When set, `NeedsApproval` omits the HMAC signature and execution requires prior shell release.
pub fn approver_token_configured() -> bool {
    std::env::var(APPROVER_TOKEN_ENV)
        .ok()
        .map(|t| !t.trim().is_empty())
        .unwrap_or(false)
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

/// One pending approval card awaiting the person's decision in the shell (NTI-103).
#[derive(Debug, Clone)]
struct PendingCard {
    id: String,
    server: String,
    name: String,
    tool: String,
    level: String,
    arguments: Value,
    args_sha256: String,
    card_json: Value,
    created_ms: u64,
    expires_ms: u64,
}

impl PendingCard {
    /// Public view shown to the shell only; omits the HMAC card signature until explicit approve.
    fn shell_view(&self) -> Value {
        json!({
            "id": self.id,
            "server": self.server,
            "tool": self.name,
            "tool_id": self.tool,
            "side_effect_level": self.level,
            "arguments": self.arguments,
            "args_sha256": self.args_sha256,
            "created_at": self.created_ms,
            "expires_at": self.expires_ms,
            "status": "pending",
        })
    }
}

struct State {
    gate: Option<ApprovalGate>,
    pending: Vec<PendingCard>,
    /// Signed cards explicitly released by the native shell (single-use, bounded by MAX_PENDING).
    released_cards: HashMap<String, (Value, u64)>,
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
            pending: Vec::new(),
            released_cards: HashMap::new(),
            audit: Vec::new(),
        })
    })
}

fn prune_pending(st: &mut State, now_ms: u64) {
    st.pending.retain(|p| p.expires_ms > now_ms);
    st.released_cards.retain(|_, (_, exp)| *exp > now_ms);
}

/// Lists pending approval cards oldest first for the shell-only approvals route (NTI-103).
/// Omits the HMAC signature so listing alone can never authorize execution (NIST AC-5).
pub fn list_pending(now_ms: u64) -> Vec<Value> {
    let Ok(mut st) = state().lock() else {
        return Vec::new();
    };
    prune_pending(&mut st, now_ms);
    st.pending.iter().map(PendingCard::shell_view).collect()
}

/// Declines and removes a pending card by id, recording the decision in the hash-chained audit log.
pub fn decline_pending(id: &str, now_ms: u64) -> bool {
    let Ok(mut st) = state().lock() else {
        return false;
    };
    prune_pending(&mut st, now_ms);
    let Some(pos) = st.pending.iter().position(|p| p.id == id) else {
        return false;
    };
    let card = st.pending.remove(pos);
    record(
        &mut st,
        now_ms,
        "shell",
        &card.tool,
        &card.level,
        "approval_declined",
    );
    true
}

/// Releases the signed one-shot card for a pending approval after native shell confirmation (NTI-103).
/// Removes the pending entry so it cannot be released twice (CWE-294).
pub fn release_pending(id: &str, now_ms: u64) -> Option<Value> {
    let Ok(mut st) = state().lock() else {
        return None;
    };
    prune_pending(&mut st, now_ms);
    let pos = st.pending.iter().position(|p| p.id == id)?;
    let card = st.pending.remove(pos);
    // Bound released_cards to MAX_PENDING by evicting the soonest-expiring entry (CWE-400).
    if st.released_cards.len() >= MAX_PENDING {
        if let Some(oldest) = st
            .released_cards
            .iter()
            .min_by_key(|(_, (_, exp))| *exp)
            .map(|(k, _)| k.clone())
        {
            st.released_cards.remove(&oldest);
        }
    }
    st.released_cards
        .insert(card.id.clone(), (card.card_json.clone(), card.expires_ms));
    record(
        &mut st,
        now_ms,
        "shell",
        &card.tool,
        &card.level,
        "approval_released",
    );
    Some(card.card_json)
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
    decide_inner(
        session,
        tool,
        level,
        args,
        card,
        now_ms,
        approver_token_configured(),
    )
}

fn decide_inner(
    session: &str,
    tool: &str,
    level: &str,
    args: &Value,
    card: Option<&Value>,
    now_ms: u64,
    shell_approver: bool,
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
            } else {
                prune_pending(st, now_ms);
                let released_for_card = if shell_approver {
                    card.and_then(|cj| cj.get("id").and_then(Value::as_str))
                        .and_then(|k| st.released_cards.get(k).map(|(v, _)| v.clone()))
                } else {
                    None
                };
                if let Some(gate) = st.gate.as_mut() {
                    match card {
                        None => match gate.check(&spec, args, now_ms) {
                            Ok(Decision::NeedsApproval(c)) => {
                                let card_json = c.to_json();
                                if st.pending.len() >= MAX_PENDING {
                                    st.pending.remove(0);
                                }
                                let entry = PendingCard {
                                    id: c.id,
                                    server: spec.server.clone(),
                                    name: spec.name.clone(),
                                    tool: tool.to_string(),
                                    level: level.to_string(),
                                    arguments: args.clone(),
                                    args_sha256: c.args_sha256,
                                    card_json: card_json.clone(),
                                    created_ms: now_ms,
                                    expires_ms: c.expires_ms,
                                };
                                // SECURITY (NTI-103, NIST AC-5): when a shell approver token is set, never
                                // hand the HMAC signature to the caller; only the shell dialog can release it.
                                let visible = if shell_approver {
                                    entry.shell_view()
                                } else {
                                    card_json
                                };
                                st.pending.push(entry);
                                (ExecDecision::NeedsApproval(visible), "approval_requested")
                            }
                            Ok(Decision::Run { .. }) => (ExecDecision::Proceed, "allowed"),
                            Err(_) => (
                                ExecDecision::Deny {
                                    code: "gate_error",
                                    message: "approval gate error".into(),
                                },
                                "gate_error",
                            ),
                        },
                        Some(cj) => {
                            let check_res = if shell_approver {
                                match released_for_card.as_ref() {
                                    Some(released) => {
                                        // Id-only retries never need the HMAC signature to travel through the agent.
                                        let candidate = if cj.get("signature").is_none() {
                                            released
                                        } else {
                                            cj
                                        };
                                        ApprovalCard::from_json(candidate)
                                            .and_then(|c| {
                                                gate.approve(&c, &spec, args, now_ms).map(|()| c.id)
                                            })
                                            .ok()
                                    }
                                    None => None,
                                }
                            } else {
                                ApprovalCard::from_json(cj)
                                    .and_then(|c| {
                                        gate.approve(&c, &spec, args, now_ms).map(|()| c.id)
                                    })
                                    .ok()
                            };
                            match check_res {
                                Some(id) => {
                                    st.pending.retain(|p| p.id != id);
                                    st.released_cards.remove(&id);
                                    (ExecDecision::Proceed, "approved")
                                }
                                // SECURITY: fixed message; never echo the card or args (CWE-209).
                                None => (
                                    ExecDecision::Deny {
                                        code: "approval_invalid",
                                        message:
                                            "approval card invalid, expired, used or for a different call"
                                                .into(),
                                    },
                                    "approval_rejected",
                                ),
                            }
                        }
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

    #[test]
    fn pending_cards_list_decline_release_and_expire() {
        let now = 5_000u64;
        let args = json!({"path": "/tmp/a"});
        let c1 = match decide("sess", "ex_p:del", "write", &args, None, now) {
            ExecDecision::NeedsApproval(c) => c,
            o => panic!("{o:?}"),
        };
        let id1 = c1["id"].as_str().unwrap().to_string();
        let listed = list_pending(now + 1);
        let found = listed.iter().find(|v| v["id"] == id1).expect("card listed");
        assert!(
            found.get("signature").is_none(),
            "signature must not leak in list"
        );
        assert_eq!(found["arguments"], args);
        assert_eq!(found["status"], "pending");

        assert!(decline_pending(&id1, now + 2));
        assert!(!decline_pending(&id1, now + 3));
        assert!(list_pending(now + 3).iter().all(|v| v["id"] != id1));

        let c2 = match decide("sess", "ex_p:put", "write", &args, None, now) {
            ExecDecision::NeedsApproval(c) => c,
            o => panic!("{o:?}"),
        };
        let id2 = c2["id"].as_str().unwrap().to_string();
        let released = release_pending(&id2, now + 5).expect("release returns signed card");
        assert_eq!(released["id"], id2);
        assert!(
            release_pending(&id2, now + 6).is_none(),
            "single release only"
        );

        let c3 = match decide("sess", "ex_p:exp", "write", &args, None, now) {
            ExecDecision::NeedsApproval(c) => c,
            o => panic!("{o:?}"),
        };
        let id3 = c3["id"].as_str().unwrap().to_string();
        assert!(list_pending(now + CARD_TTL_MS + 1)
            .iter()
            .all(|v| v["id"] != id3));
        assert!(release_pending(&id3, now + CARD_TTL_MS + 2).is_none());
        assert!(audit_chain_ok());
    }

    #[test]
    fn shell_approver_mode_blocks_self_approval_until_release() {
        let now = 10_000u64;
        let args = json!({"target": "notes.txt"});
        let view = match decide_inner("sess", "ex_s:rm", "write", &args, None, now, true) {
            ExecDecision::NeedsApproval(v) => v,
            o => panic!("{o:?}"),
        };
        let id = view["id"].as_str().unwrap().to_string();
        assert!(
            view.get("signature").is_none(),
            "shell mode must omit signature from caller response"
        );
        // Caller retrying before shell release is refused.
        assert!(matches!(
            decide_inner(
                "sess",
                "ex_s:rm",
                "write",
                &args,
                Some(&json!({"id": id})),
                now + 1,
                true
            ),
            ExecDecision::Deny {
                code: "approval_invalid",
                ..
            }
        ));
        // Native shell approves and releases the card.
        let released = release_pending(&id, now + 2).expect("released");
        assert!(released.get("signature").is_some());
        // Mismatched args fail without consuming? Note: gate.approve does not burn on arg mismatch.
        assert!(matches!(
            decide_inner(
                "sess",
                "ex_s:rm",
                "write",
                &json!({"target": "other.txt"}),
                Some(&json!({"id": id})),
                now + 3,
                true
            ),
            ExecDecision::Deny {
                code: "approval_invalid",
                ..
            }
        ));
        // Exact id-only retry succeeds once without ever handing the signature to the caller.
        assert_eq!(
            decide_inner(
                "sess",
                "ex_s:rm",
                "write",
                &args,
                Some(&json!({"id": id})),
                now + 4,
                true
            ),
            ExecDecision::Proceed
        );
        // Replay refused.
        assert!(matches!(
            decide_inner(
                "sess",
                "ex_s:rm",
                "write",
                &args,
                Some(&json!({"id": id})),
                now + 5,
                true
            ),
            ExecDecision::Deny {
                code: "approval_invalid",
                ..
            }
        ));
        assert!(audit_chain_ok());
    }
}
