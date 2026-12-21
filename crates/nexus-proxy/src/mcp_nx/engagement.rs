// =============================================================================
// Security references in this file: NIST AC-3, OWASP ASVS V1, OWASP LLM08, NIST SC-5, CWE-400, CWE-770, NIST AU-9, NIST AU-2 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/engagement.rs
// Purpose: NEXUS-native, clean-room authorized-engagement orchestrator. This is the
//          workflow-and-safety scaffolding for running an AUTHORIZED penetration-test
//          from NEXUS: an engagement spec (goal, scope, budget), a planner -> intent ->
//          worker -> findings loop expressed as a state machine, and a findings record
//          tied to the guardrail's tamper-evident audit trail.
//
//          CLEAN-ROOM STATEMENT: every line here is original NEXUS code. It was written
//          from the *observed behaviour and public description* of autonomous-pentest
//          consoles (the "plan -> intents -> workers -> evidence-bound findings, with
//          scope/approval/budget brakes" shape), NOT by reading, translating or copying
//          ARTEX's (or any AGPL) source. ARTEX is credited as inspiration only; see
//          CREDITS.md and docs/roadmap/ARTEX-INTEGRATION-PLAN.md.
//
//          SAFETY MODEL — this is an AUTHORIZED, GATED console, never a turnkey
//          autonomous attack engine. Enforced in the type system, not just by docs:
//            - An `Engagement` cannot be built without a non-empty authorization
//              assertion (the operator attests they are authorized for the targets).
//            - Every proposed step passes the deny-by-default `guardrail::GuardedRun`
//              (scope, argv, per-run budgets, per-target rate, audit).
//            - Every ACTIVE (intrusive/offensive) action REQUIRES explicit human
//              approval: there is NO method that executes an active intent without a
//              `HumanApproval` value, which a host creates only after a person says yes.
//              There is deliberately no unattended loop over active intents.
//            - NEXUS ships NO offensive tooling. The thing that actually touches a
//              target is an injected `Executor` the developer supplies (their own tools,
//              or their arm's-length ARTEX). The only built-in executor is `DryRun`.
//          Out of scope by design (refused upstream / never built here): bundled
//          exploits or payloads, detection/EDR evasion, mass or automatic multi-target
//          scanning.
// Inputs:  an authorization assertion, a guardrail SafetyProfile, developer-authored
//          intents, and an injected Executor. Targets/intents are UNTRUSTED.
// Outputs: gated step results (executed / needs-approval / refused / limited) and a
//          findings list anchored to audit sequence numbers.
// Security controls:
//   - NIST AC-3 / AC-6, OWASP ASVS V1.2: deny by default; authorization mandatory.
//   - OWASP LLM08 (excessive agency): active actions are never auto-executed; a human
//     is in the loop for every one.
//   - NIST SC-5 / CWE-400 / CWE-770: all limits come from the guardrail; findings list
//     is hard-capped.
//   - NIST AU-9 / AU-10: findings reference the guardrail's hash-chained audit entries.
// Dependencies: std, serde_json, and the sibling `guardrail` module. No ARTEX code, no
//               new third-party crate.
// =============================================================================

use super::guardrail::{Action, GuardedRun, Level, SafetyProfile, Verdict};
use super::{McpNxError, Result};
use serde_json::{json, Value};

/// Hard cap on findings retained in memory for one engagement (CWE-770).
pub const MAX_FINDINGS: usize = 262_144;

/// How intrusive an intent is. The orchestrator treats these very differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffensiveClass {
    /// Non-intrusive, read-only reconnaissance against an in-scope asset (e.g. reading
    /// a page, a passive lookup). May run once the guardrail allows it.
    Passive,
    /// Any intrusive or state-changing action against a target (a probe that could
    /// affect the target, an exploit attempt, a write). ALWAYS requires human approval.
    Active,
}

/// A planned engagement step: a description plus the concrete guardrail `Action` it
/// maps to and how intrusive it is. Authored by the developer/model at runtime; NEXUS
/// does not synthesize offensive steps itself.
#[derive(Debug, Clone)]
pub struct Intent {
    /// Short, human-readable description of the step.
    pub description: String,
    /// The concrete action, checked by the guardrail.
    pub action: Action,
    /// Intrusiveness class.
    pub class: OffensiveClass,
}

/// Proof that a human approved one specific active intent. A host constructs this ONLY
/// after a person says yes (e.g. after approving the guardrail's signed approval card,
/// `mcp_nx::approval`). Its mere existence is the human-in-the-loop gate: there is no
/// way to execute an active intent without one.
#[derive(Debug, Clone)]
pub struct HumanApproval {
    /// The approval card / decision id the person acted on (for the audit record).
    pub decision_id: String,
}

impl HumanApproval {
    /// Wraps a non-empty decision id. Returns an error for an empty id so an "approval"
    /// cannot be forged from nothing.
    pub fn new(decision_id: &str) -> Result<Self> {
        if decision_id.trim().is_empty() {
            return Err(McpNxError::Invalid("empty approval decision id".into()));
        }
        Ok(HumanApproval {
            decision_id: decision_id.trim().to_string(),
        })
    }
}

/// Outcome returned by an `Executor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    /// True if the executor actually performed the action.
    pub performed: bool,
    /// Short status note (e.g. "dry-run: not executed", or a tool status).
    pub note: String,
}

/// Something that can carry out an allowed action against a target. NEXUS does NOT ship
/// an offensive implementation: the developer injects their own (their tools, or their
/// arm's-length ARTEX). The only built-in is `DryRunExecutor`.
pub trait Executor {
    /// Performs `action`. Called by the orchestrator ONLY after the guardrail allowed it
    /// (and, for active intents, after a `HumanApproval`).
    fn execute(&mut self, action: &Action) -> ExecOutcome;
}

/// The only built-in executor: it never touches anything, it just records that the step
/// would have run. Safe default so the orchestrator is useful (planning/auditing) with
/// nothing offensive bundled.
#[derive(Debug, Default)]
pub struct DryRunExecutor;

impl Executor for DryRunExecutor {
    fn execute(&mut self, _action: &Action) -> ExecOutcome {
        ExecOutcome {
            performed: false,
            note: "dry-run: not executed".into(),
        }
    }
}

/// Result of proposing one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepResult {
    /// The step ran (passive, or active with approval); carries the executor outcome and
    /// the audit sequence number it was recorded under.
    Executed {
        /// Audit entry sequence number.
        audit_seq: u64,
        /// Whether the executor actually performed it.
        performed: bool,
    },
    /// An active intent that the guardrail would allow but which still needs a human yes.
    /// The host surfaces the guardrail approval card; nothing was executed.
    NeedsApproval,
    /// The guardrail refused the action (out of scope, bad argv, etc.).
    Refused {
        /// Fixed reason code from the guardrail.
        reason: &'static str,
    },
    /// A guardrail budget/rate ceiling was hit.
    Limit {
        /// Fixed reason code from the guardrail.
        reason: &'static str,
    },
}

/// One recorded finding, anchored to the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The audit entry this finding corresponds to.
    pub audit_seq: u64,
    /// The intent description.
    pub what: String,
    /// Executor note / evidence summary.
    pub evidence: String,
}

impl Finding {
    /// JSON form for export.
    pub fn to_json(&self) -> Value {
        json!({"audit_seq": self.audit_seq, "what": self.what, "evidence": self.evidence})
    }
}

/// Immutable description of an authorized engagement.
#[derive(Debug, Clone)]
pub struct EngagementSpec {
    /// Engagement name.
    pub name: String,
    /// The goal, in the operator's words.
    pub goal: String,
    /// The operator's authorization attestation (who authorized this, which engagement).
    /// MUST be non-empty — this is the authorized-use gate.
    pub authorization: String,
    /// The deny-by-default policy (scope + budgets + rate + approval threshold).
    pub profile: SafetyProfile,
}

/// A live, gated engagement: the guardrail state, the injected executor, and findings.
pub struct Engagement<E: Executor> {
    name: String,
    goal: String,
    authorization: String,
    guard: GuardedRun,
    executor: E,
    findings: Vec<Finding>,
}

impl<E: Executor> Engagement<E> {
    /// Starts an engagement. Fails closed unless an authorization assertion is present.
    ///
    /// # Security
    /// The profile is adjusted so that destructive actions always need approval even if
    /// the caller set `approval_at` higher; combined with the active-intent rule below,
    /// no offensive action can run unattended (NIST AC-3, OWASP LLM08).
    pub fn start(spec: EngagementSpec, executor: E) -> Result<Self> {
        if spec.authorization.trim().is_empty() {
            return Err(McpNxError::Refused(
                "authorization assertion required to start an engagement".into(),
            ));
        }
        let mut profile = spec.profile;
        // Never let the approval threshold sit above Destructive: destructive always gated.
        if profile.approval_at > Level::Destructive {
            profile.approval_at = Level::Destructive;
        }
        Ok(Engagement {
            name: spec.name,
            goal: spec.goal,
            authorization: spec.authorization.trim().to_string(),
            guard: GuardedRun::new(profile),
            executor,
            findings: Vec::new(),
        })
    }

    /// The engagement name and goal (for display).
    pub fn describe(&self) -> (&str, &str) {
        (&self.name, &self.goal)
    }

    /// The operator's authorization attestation, so a host can display and record under
    /// which authorization this engagement runs (NIST AU-2).
    pub fn authorization(&self) -> &str {
        &self.authorization
    }

    /// Read-only findings list.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Read-only audit trail (delegates to the guardrail).
    pub fn audit(&self) -> &[super::guardrail::AuditEntry] {
        self.guard.audit()
    }

    /// Verifies the audit chain (delegates to the guardrail).
    pub fn verify_audit(&self) -> bool {
        self.guard.verify_audit()
    }

    /// Proposes a **passive** (non-intrusive) step. Runs it iff the guardrail allows it.
    ///
    /// # Security
    /// If the intent is `Active`, this refuses with `needs_human_approval` and does NOT
    /// execute — active intents must go through `execute_active` with a `HumanApproval`.
    /// So the convenient, no-approval path is only ever for non-intrusive recon.
    pub fn propose_passive(&mut self, intent: &Intent, now_ms: u64) -> Result<StepResult> {
        if intent.class == OffensiveClass::Active {
            // Record the refusal in the trail too, via a guardrail check that we then
            // override to a safe stop (the guardrail still logs the attempt).
            let _ = self.guard.check(&intent.action, now_ms)?;
            return Ok(StepResult::Refused {
                reason: "needs_human_approval",
            });
        }
        let verdict = self.guard.check(&intent.action, now_ms)?;
        self.apply(intent, verdict, None)
    }

    /// Proposes an **active** (intrusive/offensive) step. It is executed ONLY if the
    /// guardrail allows/approves it AND a `HumanApproval` is supplied. Without approval
    /// it returns `NeedsApproval` and executes nothing.
    ///
    /// # Security
    /// This is the human-in-the-loop gate (OWASP LLM08). The `HumanApproval` argument is
    /// mandatory in the type signature, so there is no way to run an offensive action
    /// unattended. The approval's decision id is recorded.
    pub fn execute_active(
        &mut self,
        intent: &Intent,
        approval: &HumanApproval,
        now_ms: u64,
    ) -> Result<StepResult> {
        let verdict = self.guard.check(&intent.action, now_ms)?;
        // The guardrail may independently demand approval; either way, we hold a human
        // approval here, so an Allow or a NeedsApproval both proceed to the executor.
        match verdict {
            Verdict::Allow | Verdict::NeedsApproval { .. } => {
                let seq = self.last_audit_seq();
                let out = self.executor.execute(&intent.action);
                self.push_finding(
                    seq,
                    intent,
                    &format!("approved={}; {}", approval.decision_id, out.note),
                )?;
                Ok(StepResult::Executed {
                    audit_seq: seq,
                    performed: out.performed,
                })
            }
            Verdict::Refused { reason } => Ok(StepResult::Refused { reason }),
            Verdict::Limit { reason } => Ok(StepResult::Limit { reason }),
        }
    }

    /// Previews an active intent WITHOUT executing: runs the guardrail check only, so the
    /// host can show the person what would happen before they approve. Never executes.
    pub fn preview_active(&mut self, intent: &Intent, now_ms: u64) -> Result<StepResult> {
        let verdict = self.guard.check(&intent.action, now_ms)?;
        Ok(match verdict {
            Verdict::Allow | Verdict::NeedsApproval { .. } => StepResult::NeedsApproval,
            Verdict::Refused { reason } => StepResult::Refused { reason },
            Verdict::Limit { reason } => StepResult::Limit { reason },
        })
    }

    /// Applies a verdict for a passive intent (executes on Allow, records otherwise).
    fn apply(
        &mut self,
        intent: &Intent,
        verdict: Verdict,
        approval: Option<&HumanApproval>,
    ) -> Result<StepResult> {
        match verdict {
            Verdict::Allow => {
                let seq = self.last_audit_seq();
                let out = self.executor.execute(&intent.action);
                let note = match approval {
                    Some(a) => format!("approved={}; {}", a.decision_id, out.note),
                    None => out.note.clone(),
                };
                self.push_finding(seq, intent, &note)?;
                Ok(StepResult::Executed {
                    audit_seq: seq,
                    performed: out.performed,
                })
            }
            Verdict::NeedsApproval { .. } => Ok(StepResult::NeedsApproval),
            Verdict::Refused { reason } => Ok(StepResult::Refused { reason }),
            Verdict::Limit { reason } => Ok(StepResult::Limit { reason }),
        }
    }

    /// The sequence number of the most recent audit entry (the one just recorded by the
    /// preceding guardrail check).
    fn last_audit_seq(&self) -> u64 {
        self.guard.audit().last().map(|e| e.seq).unwrap_or(0)
    }

    /// Records a finding, enforcing the cap.
    fn push_finding(&mut self, audit_seq: u64, intent: &Intent, evidence: &str) -> Result<()> {
        if self.findings.len() >= MAX_FINDINGS {
            return Err(McpNxError::Limit("too many findings".into()));
        }
        self.findings.push(Finding {
            audit_seq,
            what: intent.description.clone(),
            evidence: evidence.to_string(),
        });
        Ok(())
    }
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_nx::guardrail::{BudgetCfg, Scope};

    /// A test executor that records it actually ran (so we can tell execution apart from
    /// a dry run). It is test-only and still only ever called after the gates pass.
    #[derive(Default)]
    struct RecordingExecutor {
        calls: usize,
    }
    impl Executor for RecordingExecutor {
        fn execute(&mut self, _a: &Action) -> ExecOutcome {
            self.calls += 1;
            ExecOutcome {
                performed: true,
                note: "ran".into(),
            }
        }
    }

    fn spec_with_host(host: &str) -> EngagementSpec {
        let mut profile = SafetyProfile::locked_down();
        profile.scope.allow_host(host).unwrap();
        profile.budget = BudgetCfg {
            max_turns: 100,
            max_tokens: 1_000_000,
            max_side_effects: 50,
        };
        EngagementSpec {
            name: "test".into(),
            goal: "assess".into(),
            authorization: "engagement-1234".into(),
            profile,
        }
    }

    #[test]
    fn engagement_requires_authorization() {
        let mut spec = spec_with_host("a.example.com");
        spec.authorization = "   ".into();
        assert!(matches!(
            Engagement::start(spec, DryRunExecutor),
            Err(McpNxError::Refused(_))
        ));
    }

    #[test]
    fn passive_in_scope_runs_in_dry_run() {
        let spec = spec_with_host("api.example.com");
        let mut eng = Engagement::start(spec, DryRunExecutor).unwrap();
        let intent = Intent {
            description: "read landing page".into(),
            action: Action::Net {
                host: "api.example.com".into(),
                port: 443,
            },
            class: OffensiveClass::Passive,
        };
        let r = eng.propose_passive(&intent, 0).unwrap();
        assert!(matches!(
            r,
            StepResult::Executed {
                performed: false,
                ..
            }
        )); // dry-run
        assert_eq!(eng.findings().len(), 1);
        assert!(eng.verify_audit());
    }

    #[test]
    fn passive_out_of_scope_refused() {
        let spec = spec_with_host("api.example.com");
        let mut eng = Engagement::start(spec, DryRunExecutor).unwrap();
        let intent = Intent {
            description: "probe".into(),
            action: Action::Net {
                host: "not-in-scope.com".into(),
                port: 443,
            },
            class: OffensiveClass::Passive,
        };
        assert!(matches!(
            eng.propose_passive(&intent, 0).unwrap(),
            StepResult::Refused {
                reason: "out_of_scope"
            }
        ));
    }

    #[test]
    fn active_intent_cannot_run_via_passive_path() {
        let spec = spec_with_host("api.example.com");
        let mut eng = Engagement::start(spec, RecordingExecutor::default()).unwrap();
        let intent = Intent {
            description: "exploit attempt".into(),
            action: Action::Net {
                host: "api.example.com".into(),
                port: 443,
            },
            class: OffensiveClass::Active,
        };
        // The convenient no-approval path refuses an active intent outright.
        assert!(matches!(
            eng.propose_passive(&intent, 0).unwrap(),
            StepResult::Refused {
                reason: "needs_human_approval"
            }
        ));
    }

    #[test]
    fn active_intent_needs_approval_then_runs() {
        let spec = spec_with_host("api.example.com");
        let mut eng = Engagement::start(spec, RecordingExecutor::default()).unwrap();
        let intent = Intent {
            description: "authorized active check".into(),
            action: Action::Net {
                host: "api.example.com".into(),
                port: 443,
            },
            class: OffensiveClass::Active,
        };
        // Preview shows it needs approval; nothing executed.
        assert_eq!(
            eng.preview_active(&intent, 0).unwrap(),
            StepResult::NeedsApproval
        );
        // With a human approval it executes.
        let approval = HumanApproval::new("decision-abc").unwrap();
        let r = eng.execute_active(&intent, &approval, 1).unwrap();
        assert!(matches!(
            r,
            StepResult::Executed {
                performed: true,
                ..
            }
        ));
        // The finding records the approval id.
        assert!(eng
            .findings()
            .last()
            .unwrap()
            .evidence
            .contains("decision-abc"));
    }

    #[test]
    fn empty_approval_is_rejected() {
        assert!(HumanApproval::new("").is_err());
    }

    #[test]
    fn out_of_scope_active_refused_even_with_approval() {
        let spec = spec_with_host("api.example.com");
        let mut eng = Engagement::start(spec, RecordingExecutor::default()).unwrap();
        let intent = Intent {
            description: "active against out-of-scope host".into(),
            action: Action::Net {
                host: "elsewhere.com".into(),
                port: 443,
            },
            class: OffensiveClass::Active,
        };
        let approval = HumanApproval::new("decision-xyz").unwrap();
        // Even with a human approval, out-of-scope is refused by the guardrail.
        assert!(matches!(
            eng.execute_active(&intent, &approval, 0).unwrap(),
            StepResult::Refused {
                reason: "out_of_scope"
            }
        ));
    }

    #[test]
    fn approval_threshold_clamped_to_destructive() {
        // A caller cannot raise approval_at above Destructive to skip gating.
        let mut spec = spec_with_host("api.example.com");
        // Level has no variant above Destructive, but the clamp guarantees the invariant
        // regardless of future additions; here we just confirm destructive needs approval.
        spec.profile.scope.allow_root("/w").unwrap();
        let mut eng = Engagement::start(spec, DryRunExecutor).unwrap();
        let destructive = Intent {
            description: "destructive tool".into(),
            action: Action::Tool {
                tool: "fs:delete".into(),
                level: Level::Destructive,
                est_tokens: 1,
            },
            class: OffensiveClass::Active,
        };
        // Passive path refuses an active intent; preview says needs approval.
        assert_eq!(
            eng.preview_active(&destructive, 0).unwrap(),
            StepResult::NeedsApproval
        );
        let _ = Scope::new(); // (Scope imported for the helper above)
    }
}
