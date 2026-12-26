// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/exec_gate.rs
// Purpose: Opt-in per-call approval for POST /nexus/tools/execute (P2P-AI-IDE HX-17) and for every
//          step of POST /nexus/workflows/execute.
//          Off unless NEXUS_MCP_NX_EXEC=1. When on, the server decides by the TRUSTED side-effect
//          level (never the request's):
//            readonly    -> proceeds;
//            write       -> is held until the holder of the approver token releases it;
//            destructive -> refused unless NEXUS_MCP_NX_ALLOW_DESTRUCTIVE=1, and then it is held too.
//          Without NEXUS_MCP_NX_APPROVER_TOKEN nobody but the caller could answer, so both levels
//          are refused. The caller of a held call gets its id and never the signed card (NIST AC-5).
//          The card (approval::ApprovalGate, HMAC-SHA256) binds tool, level, SHA-256 of the
//          canonical args and an expiry; it is single use. The HMAC key is random per process
//          (CSPRNG), never configurable or logged. Every decision is appended to a hash-chained,
//          bounded audit log (SHA-256), in addition to the tool_gate/guardrail budgets.
// Inputs:  tool id, trusted level, args, the approval a caller sends back (untrusted).
// Outputs: ExecDecision; answers for held and refused calls; audit entries (no argument values).
// Security controls: NIST CM-7 / AC-3 / AC-5 / AC-6, CWE-862, CWE-345 / CWE-294 / CWE-208 (via
//          approval.rs), CWE-400 (audit, pending and argument caps), CWE-532 (no args in the log),
//          NIST AU-9 / AU-10 (hash chain).
// Dependencies: ring, getrandom (already used by approval.rs).
// =============================================================================

use super::approval::{ApprovalCard, ApprovalGate, Decision};
use super::catalog::{ToolSource, ToolSpec};
use crate::executor::{ToolExecuteResponse, APPROVAL_REQUIRED};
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
/// Largest arguments of a held call as JSON text, the same as for a call to the MCP gateway (CWE-400).
pub const MAX_HELD_ARGS_BYTES: usize = 256 * 1024;
/// Longest server or tool name of a held call, the same as NEXUS Desktop accepts in the list.
const MAX_NAME_CHARS: usize = 200;
/// Most audit entries kept (oldest dropped; the chain head keeps verifying the rest).
pub const MAX_AUDIT: usize = 10_000;
/// Answer to a call that needs a yes while no approver token is configured.
const NO_APPROVER: &str = "this tool writes or deletes, so a person has to approve the call first, but no approver token is configured (NEXUS_MCP_NX_APPROVER_TOKEN); nothing ran";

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

/// The approver token, or `None` when none is set that keeps the approver apart from the callers.
///
/// SECURITY: a token equal to `NEXUS_MANAGEMENT_TOKEN` counts as not configured: every caller of the
/// gated routes holds that one and could then approve its own call (NIST AC-5).
pub(crate) fn approver_token() -> Option<String> {
    let token = std::env::var(APPROVER_TOKEN_ENV).ok()?.trim().to_string();
    let shared = std::env::var("NEXUS_MANAGEMENT_TOKEN").is_ok_and(|m| m.trim() == token);
    (!token.is_empty() && !shared).then_some(token)
}

/// True when a separate approver token is configured (NTI-103, NIST AC-5). Without one every call that
/// writes or deletes is refused while the gate is on.
pub fn approver_token_configured() -> bool {
    approver_token().is_some()
}

/// What the route must do.
#[derive(Debug, Clone, PartialEq)]
pub enum ExecDecision {
    /// Run the tool now.
    Proceed,
    /// Halt; nothing ran. The call waits for the holder of the approver token under this id. The id
    /// approves nothing, so the caller may have it (NIST AC-5).
    NeedsApproval { id: String },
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
    /// What the approver sees; omits the HMAC card signature.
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
    /// Signed cards that the approver released (single-use, bounded by MAX_PENDING).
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

/// True for a call that the approver can be shown: named server and tool without control, separator or
/// text-direction characters, and arguments that are a JSON object (or left out) of bounded size.
///
/// SECURITY: NEXUS Desktop refuses the whole list when one entry breaks these rules, so such a call is
/// refused here instead of hiding the other held calls (CWE-20, CWE-451, CWE-400).
fn can_be_shown(server: &str, name: &str, args: &Value) -> bool {
    let plain = |s: &str| {
        !s.is_empty()
            && s.chars().count() <= MAX_NAME_CHARS
            && !s.chars().any(|c| {
                c.is_control()
                    || ('\u{200e}'..='\u{200f}').contains(&c)
                    || ('\u{2028}'..='\u{202e}').contains(&c)
                    || ('\u{2066}'..='\u{2069}').contains(&c)
            })
    };
    plain(server)
        && plain(name)
        && (args.is_object() || args.is_null())
        && args.to_string().len() <= MAX_HELD_ARGS_BYTES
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

/// Answer for the caller of a held call, in the form of a call that the MCP gateway holds, so every
/// client that knows that form shows it as waiting and not as done (CWE-451).
///
/// SECURITY: it names the id and nothing of the card: no signature, no arguments (NIST AC-5).
pub(crate) fn held_response(tool_call_id: String, id: &str) -> ToolExecuteResponse {
    let mut answer = stopped_response(tool_call_id, APPROVAL_REQUIRED.to_string());
    answer.summary = format!(
        "Waiting for a person's approval (approval {id}); nothing ran. Once it is approved, send the same call again with \"mcp_nx_approval\": {{\"id\": \"{id}\"}}."
    );
    answer.approval_id = Some(id.to_string());
    answer
}

/// Answer for a call that did not run because of `reason`.
fn stopped_response(tool_call_id: String, reason: String) -> ToolExecuteResponse {
    ToolExecuteResponse {
        tool_call_id,
        success: false,
        summary: reason.clone(),
        extracted_facts: vec![],
        error: Some(reason),
        raw_artifact_id: None,
        next_capabilities: vec![],
        cache_hit: false,
        deduplicated: None,
        approval_id: None,
    }
}

/// Asks the gate about one workflow step, with the same rules as for a single call.
///
/// `level` is the trusted level; `approval` is what the caller sent in the step's `mcp_nx_approval`.
/// Returns `None` when the step may run (always while the gate is off), otherwise the step's answer:
/// `error` is `approval_required` for a held step and the reason for a refused one.
///
/// SECURITY: without this a one-step workflow would run a tool that the single call holds (CWE-862).
pub(crate) fn stop_step(
    session: &str,
    tool: &str,
    level: &str,
    args: &Value,
    approval: Option<&Value>,
    tool_call_id: &str,
) -> Option<ToolExecuteResponse> {
    if !enabled() {
        return None;
    }
    let now_ms = crate::cache::now_epoch_ms().max(0) as u64;
    match decide(session, tool, level, args, approval, now_ms) {
        ExecDecision::Proceed => None,
        ExecDecision::NeedsApproval { id } => Some(held_response(tool_call_id.to_string(), &id)),
        ExecDecision::Deny { message, .. } => {
            Some(stopped_response(tool_call_id.to_string(), message))
        }
    }
}

/// Decides one call. `level` MUST be the trusted level (registry/policy), never the request's.
/// `card` is the approval that the caller sent back: `{"id": ...}` of a call that was released.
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
            } else if !shell_approver {
                // SECURITY: a card that only the caller could answer is no approval, so the call is refused
                // instead of handing out the signed card (NIST AC-5, CWE-862).
                (
                    ExecDecision::Deny {
                        code: "approver_token_unconfigured",
                        message: NO_APPROVER.into(),
                    },
                    "refused_no_approver",
                )
            } else if !can_be_shown(server, name, args) {
                (
                    ExecDecision::Deny {
                        code: "cannot_be_shown",
                        message: "the call cannot be shown for approval: it needs a plain tool name and a JSON object of at most 256 KiB as arguments; nothing ran"
                            .into(),
                    },
                    "refused_unshowable",
                )
            } else {
                prune_pending(st, now_ms);
                let released = card
                    .and_then(|cj| cj.get("id").and_then(Value::as_str))
                    .and_then(|k| st.released_cards.get(k).map(|(v, _)| v.clone()));
                if let Some(gate) = st.gate.as_mut() {
                    match card {
                        None => match gate.check(&spec, args, now_ms) {
                            Ok(Decision::NeedsApproval(c)) => {
                                let card_json = c.to_json();
                                if st.pending.len() >= MAX_PENDING {
                                    st.pending.remove(0);
                                }
                                let id = c.id.clone();
                                st.pending.push(PendingCard {
                                    id: c.id,
                                    server: spec.server.clone(),
                                    name: spec.name.clone(),
                                    tool: tool.to_string(),
                                    level: level.to_string(),
                                    // Arguments that were left out are shown as an empty object.
                                    arguments: if args.is_null() {
                                        json!({})
                                    } else {
                                        args.clone()
                                    },
                                    args_sha256: c.args_sha256,
                                    card_json,
                                    created_ms: now_ms,
                                    expires_ms: c.expires_ms,
                                });
                                // SECURITY: only the id goes to the caller; the signed card stays here until
                                // the approver releases it (NTI-103, NIST AC-5).
                                (ExecDecision::NeedsApproval { id }, "approval_requested")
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
                            // SECURITY: only a card that the approver released counts; an id that still waits,
                            // was declined or was never given out is refused.
                            let approved = released.as_ref().and_then(|released| {
                                // The id is enough: the signature does not have to travel through the agent.
                                // A caller that sends one anyway is held to it.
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
                            });
                            match approved {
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
                                            "approval invalid, not given yet, expired, used or for a different call"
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
    use std::sync::MutexGuard;

    /// The tests share the process-wide list of held calls but use clocks of their own, so one test's later
    /// time would let another test's calls expire: those that hold calls run one at a time.
    fn alone() -> MutexGuard<'static, ()> {
        static ONE: Mutex<()> = Mutex::new(());
        ONE.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The gate with an approver token configured. The environment is shared by all tests of this binary,
    /// so they say it here instead of setting the variable.
    fn ask(tool: &str, args: &Value, card: Option<&Value>, now_ms: u64) -> ExecDecision {
        decide_inner("s", tool, "write", args, card, now_ms, true)
    }

    fn held(tool: &str, args: &Value, now_ms: u64) -> String {
        match ask(tool, args, None, now_ms) {
            ExecDecision::NeedsApproval { id } => id,
            o => panic!("{o:?}"),
        }
    }

    fn refused(decision: &ExecDecision) -> &'static str {
        match decision {
            ExecDecision::Deny { code, .. } => code,
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn readonly_proceeds() {
        let args = json!({});
        for approver in [true, false] {
            let d = decide_inner("s", "ex_ro:read", "readonly", &args, None, 1, approver);
            assert_eq!(d, ExecDecision::Proceed);
        }
    }

    #[test]
    fn destructive_refused_without_opt_in() {
        std::env::remove_var(ALLOW_DESTRUCTIVE_ENV);
        let d = decide("s", "ex_d:rm", "destructive", &json!({}), None, 1);
        assert_eq!(refused(&d), "destructive_refused");
    }

    /// Before 2026-12-26 this call gave its caller the signed card, which the same caller could send back.
    #[test]
    fn without_an_approver_token_a_write_is_refused_and_nothing_waits() {
        let _alone = alone();
        let args = json!({"p": 1});
        let d = decide_inner("s", "ex_n:put", "write", &args, None, 10, false);
        assert_eq!(refused(&d), "approver_token_unconfigured");
        assert!(!format!("{d:?}").contains("signature"));
        assert!(list_pending(11).iter().all(|v| v["tool_id"] != "ex_n:put"));
        assert_eq!(audit_for("ex_n:put")[0].outcome, "refused_no_approver");
        // A card released earlier does not help either.
        let id = held("ex_n:put", &args, 12);
        release_pending(&id, 13).expect("released");
        let again = json!({"id": id});
        let d = decide_inner("s", "ex_n:put", "write", &args, Some(&again), 14, false);
        assert_eq!(refused(&d), "approver_token_unconfigured");
    }

    #[test]
    fn write_needs_card_then_runs_once() {
        let _alone = alone();
        let args = json!({"p": 1});
        let id = held("ex_w:put", &args, 10);
        let card = release_pending(&id, 11).expect("released");
        // different args -> rejected, and it does not burn the card
        let d = ask("ex_w:put", &json!({"p": 2}), Some(&card), 12);
        assert_eq!(refused(&d), "approval_invalid");
        assert_eq!(
            ask("ex_w:put", &args, Some(&card), 13),
            ExecDecision::Proceed
        );
        // replay
        let d = ask("ex_w:put", &args, Some(&card), 14);
        assert_eq!(refused(&d), "approval_invalid");
        // expiry
        let id = held("ex_w:put", &args, 20);
        let card = release_pending(&id, 21).expect("released");
        let d = ask("ex_w:put", &args, Some(&card), 20 + CARD_TTL_MS + 1);
        assert_eq!(refused(&d), "approval_invalid");
        // forged signature
        let id = held("ex_w:put", &args, 30);
        let mut card = release_pending(&id, 31).expect("released");
        card["signature"] = json!("00".repeat(32));
        let d = ask("ex_w:put", &args, Some(&card), 32);
        assert_eq!(refused(&d), "approval_invalid");
        assert!(audit_len() >= 6 && audit_chain_ok());
    }

    #[test]
    fn unknown_level_fails_closed() {
        let d = decide("s", "ex_u:x", "bogus", &json!({}), None, 1);
        assert_eq!(refused(&d), "unknown_level");
    }

    /// One entry that the desktop cannot show would make it refuse the whole list of held calls.
    #[test]
    fn a_call_that_cannot_be_shown_is_refused_not_held() {
        let _alone = alone();
        let long = "x".repeat(MAX_NAME_CHARS + 1);
        for tool in ["ex_v:", ":put", "ex_v:a\nb", "ex_v:\u{202e}", long.as_str()] {
            let d = ask(tool, &json!({}), None, 1);
            assert_eq!(refused(&d), "cannot_be_shown", "{tool:?}");
        }
        for args in [
            json!([1]),
            json!("x"),
            json!({"a": "x".repeat(MAX_HELD_ARGS_BYTES)}),
        ] {
            let d = ask("ex_v:put", &args, None, 1);
            assert_eq!(refused(&d), "cannot_be_shown");
        }
        // Arguments that were left out are shown as an empty object, and the same call runs after the yes.
        let id = held("ex_v:put", &Value::Null, 2);
        let list = list_pending(3);
        let entry = list.iter().find(|v| v["id"] == id).expect("listed");
        assert_eq!(entry["arguments"], json!({}));
        release_pending(&id, 4).expect("released");
        let again = json!({"id": id});
        assert_eq!(
            ask("ex_v:put", &Value::Null, Some(&again), 5),
            ExecDecision::Proceed
        );
    }

    #[test]
    fn pending_cards_list_decline_release_and_expire() {
        let _alone = alone();
        let now = 5_000u64;
        let args = json!({"path": "/tmp/a"});
        let id1 = held("ex_p:del", &args, now);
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

        let id2 = held("ex_p:put", &args, now);
        let released = release_pending(&id2, now + 5).expect("release returns signed card");
        assert_eq!(released["id"], id2);
        assert!(
            release_pending(&id2, now + 6).is_none(),
            "single release only"
        );

        let id3 = held("ex_p:exp", &args, now);
        assert!(list_pending(now + CARD_TTL_MS + 1)
            .iter()
            .all(|v| v["id"] != id3));
        assert!(release_pending(&id3, now + CARD_TTL_MS + 2).is_none());
        assert!(audit_chain_ok());
    }

    #[test]
    fn a_caller_cannot_approve_its_own_call() {
        let _alone = alone();
        let now = 10_000u64;
        let args = json!({"target": "notes.txt"});
        let id = held("ex_s:rm", &args, now);
        let again = json!({"id": id});
        // The answer for the caller names the id and nothing of the card.
        let answer = serde_json::to_value(held_response("c1".into(), &id)).unwrap();
        assert_eq!(answer["success"], false);
        assert_eq!(answer["error"], APPROVAL_REQUIRED);
        assert_eq!(answer["approval_id"], id);
        let text = answer.to_string();
        assert!(
            !text.contains("signature") && !text.contains("notes.txt"),
            "{text}"
        );
        // Caller retrying before the release is refused.
        let d = ask("ex_s:rm", &args, Some(&again), now + 1);
        assert_eq!(refused(&d), "approval_invalid");
        // The approver releases the card.
        let released = release_pending(&id, now + 2).expect("released");
        assert!(released.get("signature").is_some());
        // Other arguments are refused and do not use the approval up.
        let other = json!({"target": "other.txt"});
        let d = ask("ex_s:rm", &other, Some(&again), now + 3);
        assert_eq!(refused(&d), "approval_invalid");
        // The same call with the id runs once.
        assert_eq!(
            ask("ex_s:rm", &args, Some(&again), now + 4),
            ExecDecision::Proceed
        );
        let d = ask("ex_s:rm", &args, Some(&again), now + 5);
        assert_eq!(refused(&d), "approval_invalid");
        assert!(audit_chain_ok());
    }
}
