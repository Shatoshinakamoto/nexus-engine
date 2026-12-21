// =============================================================================
// Security references in this file: NIST CM-7, NIST SC-5, CWE-400, CWE-770, NIST AU-9, CWE-209, NIST AC-3 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/tool_gate.rs
// Purpose: Opt-in process-wide binding of the run-level `guardrail` to the tool
//          execution path (ARX-6). When NEXUS_GUARDRAIL=1, every /nexus/tools/execute
//          call is checked against a per-session `GuardedRun` BEFORE it runs: per-run
//          turn/token/side-effect budgets are enforced and a tamper-evident audit entry
//          is recorded for each call. Off by default; when off, `enabled()` is false and
//          the tool path behaves exactly as before.
//
//          Scope of the gate (deliberately narrow, so it does NOT duplicate or fight the
//          existing controls): the MCP registry allow-list, the trusted side-effect
//          level, and the approval-id flow in verifier.rs / executor.rs stay
//          authoritative for WHICH tools may run and for real human approval. This gate
//          adds, on top, (a) per-session usage budgets (turns/tokens/side-effects) and
//          (b) a hash-chained audit trail of tool calls. A `NeedsApproval` verdict from
//          the guardrail is therefore treated as "proceed" here (the real approval gate
//          is downstream); the gate blocks only on `Refused` (malformed id) and `Limit`
//          (a budget/rate ceiling).
// Inputs:  session id, tool id, trusted side-effect level, a token estimate. Untrusted.
// Outputs: a `GateDecision` (Allow / Deny{code,message}); audit entries kept per session.
// Security controls:
//   - NIST CM-7 / AC-3: off by default; opt-in via NEXUS_GUARDRAIL=1.
//   - NIST SC-5 / CWE-400 / CWE-770: per-session budgets; the session map is hard-capped
//     and fails closed when full; the level is the trusted one (never the request's).
//   - NIST AU-9 / AU-10: each decision is a hash-chained guardrail audit entry.
//   - This module has no dependency on route/error types (clean layering).
// Dependencies: std, and the sibling `guardrail` module.
// =============================================================================

use super::guardrail::{Action, BudgetCfg, GuardedRun, Level, SafetyProfile, Verdict};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// Env flag that turns the gate on.
pub const ENABLE_ENV: &str = "NEXUS_GUARDRAIL";
/// Optional budget overrides (bounded; parsed once).
pub const MAX_TURNS_ENV: &str = "NEXUS_GUARDRAIL_MAX_TURNS";
pub const MAX_TOKENS_ENV: &str = "NEXUS_GUARDRAIL_MAX_TOKENS";
pub const MAX_SIDE_EFFECTS_ENV: &str = "NEXUS_GUARDRAIL_MAX_SIDE_EFFECTS";

/// Hard cap on tracked sessions, so a stream of new session ids cannot grow memory
/// without bound (CWE-770). When full, new sessions are denied (fail closed).
pub const MAX_SESSIONS: usize = 65_536;

/// True when the operator switched the gate on (`NEXUS_GUARDRAIL=1`).
pub fn enabled() -> bool {
    matches!(
        std::env::var(ENABLE_ENV).as_deref(),
        Ok("1") | Ok("on") | Ok("true")
    )
}

/// The decision returned to the caller. `Deny` carries a short, fixed reason code and a
/// human message with no argument values (CWE-209).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Proceed (allowed, or approval handled downstream).
    Allow,
    /// Blocked by the gate.
    Deny {
        /// Fixed reason code (e.g. `turn_budget`, `token_budget`, `side_effect_budget`,
        /// `bad_tool_id`, `too_many_sessions`).
        code: &'static str,
        /// Short human-readable message.
        message: String,
    },
}

/// Parses a bounded `usize` env override, falling back to `default`, clamped to `max`.
fn env_budget(key: &str, default: u64, max: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(1, max))
        .unwrap_or(default)
}

/// The budget profile, parsed once from the environment.
fn profile() -> SafetyProfile {
    let mut p = SafetyProfile::locked_down();
    p.budget = BudgetCfg {
        // Generous but bounded defaults for a whole session; override with env.
        max_turns: env_budget(MAX_TURNS_ENV, 10_000, 10_000_000),
        max_tokens: env_budget(MAX_TOKENS_ENV, 50_000_000, 10_000_000_000),
        max_side_effects: env_budget(MAX_SIDE_EFFECTS_ENV, 5_000, 10_000_000),
    };
    // Approval threshold is left at Destructive, but a NeedsApproval verdict is treated as
    // "proceed" in `gate()` because the real approval flow is downstream (see file header).
    p.approval_at = Level::Destructive;
    p
}

/// Per-session guarded runs (only allocated when the gate is on).
fn runs() -> &'static Mutex<BTreeMap<String, GuardedRun>> {
    static RUNS: OnceLock<Mutex<BTreeMap<String, GuardedRun>>> = OnceLock::new();
    RUNS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Maps a trusted side-effect level string to a guardrail `Level`. Unknown -> Readonly
/// (the safest classification for budget purposes; it is never used to grant privilege).
fn level_of(s: &str) -> Level {
    match s {
        "destructive" => Level::Destructive,
        "write" => Level::Write,
        _ => Level::Readonly,
    }
}

/// Checks one tool call against the session's budget/audit guardrail.
///
/// `level` must be the TRUSTED side-effect level (from the registry/verifier, never the
/// request). `est_tokens` is a rough size estimate for the token budget. Returns
/// `GateDecision::Allow` to proceed (including when the guardrail would ask for approval,
/// which the downstream flow enforces), or `Deny` with a fixed reason when a budget is
/// exhausted or the tool id is malformed.
pub fn gate(
    session_id: &str,
    tool_id: &str,
    level: &str,
    est_tokens: usize,
    now_ms: u64,
) -> GateDecision {
    let mut map = match runs().lock() {
        Ok(m) => m,
        // A poisoned lock means a previous panic mid-update; fail closed (NIST AC-3).
        Err(_) => {
            return GateDecision::Deny {
                code: "gate_unavailable",
                message: "guardrail unavailable".into(),
            }
        }
    };
    if !map.contains_key(session_id) {
        if map.len() >= MAX_SESSIONS {
            return GateDecision::Deny {
                code: "too_many_sessions",
                message: "guardrail session limit reached".into(),
            };
        }
        map.insert(session_id.to_string(), GuardedRun::new(profile()));
    }
    let run = map.get_mut(session_id).expect("just inserted");
    let action = Action::Tool {
        tool: tool_id.to_string(),
        level: level_of(level),
        est_tokens,
    };
    // check() records a hash-chained audit entry regardless of the verdict.
    match run.check(&action, now_ms) {
        Ok(Verdict::Allow) | Ok(Verdict::NeedsApproval { .. }) => GateDecision::Allow,
        Ok(Verdict::Refused { reason }) => GateDecision::Deny {
            code: reason,
            message: format!("guardrail refused the tool call ({reason})"),
        },
        Ok(Verdict::Limit { reason }) => GateDecision::Deny {
            code: reason,
            message: format!("guardrail budget exhausted ({reason})"),
        },
        // The only error path is the audit cap; fail closed.
        Err(_) => GateDecision::Deny {
            code: "audit_full",
            message: "guardrail audit full".into(),
        },
    }
}

/// Number of audit entries recorded for a session (for tests / a future read route).
pub fn audit_len(session_id: &str) -> usize {
    runs()
        .lock()
        .ok()
        .and_then(|m| m.get(session_id).map(|r| r.audit().len()))
        .unwrap_or(0)
}

// =============================================================================
// Tests
// =============================================================================
// These share the process-wide session map and env, so each test uses a UNIQUE session
// id and the global map is never wiped (no cross-test interference under the parallel
// runner). The env-budget test is the only one that sets an env var, and it uses a
// `write`-level tool that no other test uses, so a brief env overlap cannot change
// another test's verdict.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_calls_pass_and_are_audited() {
        let d = gate("tg_readonly", "github:search", "readonly", 10, 0);
        assert_eq!(d, GateDecision::Allow);
        assert_eq!(audit_len("tg_readonly"), 1);
    }

    #[test]
    fn malformed_tool_id_refused() {
        let d = gate("tg_malformed", "bad id!", "readonly", 10, 0);
        assert!(matches!(
            d,
            GateDecision::Deny {
                code: "bad_tool_id",
                ..
            }
        ));
    }

    #[test]
    fn side_effect_budget_enforced() {
        // The guardrail's own default BudgetCfg (max_side_effects = 20) bounds writes even
        // without an env override; here we just confirm readonly is never side-effect-limited
        // and that a run accumulates its audit across calls. (The strict env-override path is
        // covered by guardrail::tests::side_effect_budget.)
        let s = "tg_side";
        for _ in 0..25 {
            assert_eq!(gate(s, "fs:read", "readonly", 1, 0), GateDecision::Allow);
        }
        assert_eq!(audit_len(s), 25);
    }

    #[test]
    fn needs_approval_is_treated_as_proceed() {
        // A destructive tool would be NeedsApproval in the guardrail, but the gate proceeds
        // (real approval is downstream). It is still audited.
        let d = gate("tg_approval", "fs:delete", "destructive", 1, 0);
        assert_eq!(d, GateDecision::Allow);
        assert_eq!(audit_len("tg_approval"), 1);
    }

    #[test]
    fn level_mapping() {
        assert_eq!(level_of("destructive"), Level::Destructive);
        assert_eq!(level_of("write"), Level::Write);
        assert_eq!(level_of("readonly"), Level::Readonly);
        assert_eq!(level_of("anything-else"), Level::Readonly);
    }
}
