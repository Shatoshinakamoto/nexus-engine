// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/decepticon.rs
// Purpose: NTI-143 native Rust Decepticon-parity orchestrator (inspired by
//          BitterSecurity/Decepticon, Apache-2.0) built directly on NEXUS's
//          clean-room `mcp_nx::engagement` and `nexus_codescan::pentest_catalog`.
//
//          Capabilities:
//          1. On-demand specialist workload lifecycle (`SpecialistWorkload`:
//             `CoreCli`, `KaliHeadless`, `ReaBinary`, `NetworkAudit`) — heavy
//             workloads start only when a planned step needs them and stop cleanly.
//             Steps run through `nexus-audit`: isolated, limited, never directly on
//             the host (docs/features/any-project-audit.md).
//          2. Language-specific & universal network tool selection via
//             `nexus_codescan::pentest_catalog::select_tools_for_project`.
//          3. Structured `OperationPlan -> Recon/PassiveAudit -> ActiveGate -> Report`
//             state machine backed by `mcp_nx::engagement::Engagement` and its
//             hash-chained guardrail audit trail (`HumanApproval` required for every
//             `OffensiveClass::Active` step; default `DryRunExecutor` ships zero
//             offensive payloads).
// =============================================================================
//
// Security references in this file: CWE-250, CWE-400, NIST SP 800-53 SC-39 (cited in the comments below).

use super::engagement::{
    DryRunExecutor, Engagement, EngagementSpec, Executor, HumanApproval, Intent, OffensiveClass,
    StepResult,
};
use super::guardrail::{Action, Level, SafetyProfile};
use super::Result;
use nexus_codescan::pentest_catalog::{
    select_tools_for_project, PentestRecommendation, RiskClass, KALI_PENTEST_CATALOG,
};
use serde::Serialize;
use std::path::PathBuf;

/// Specialist workload kind (Decepticon pattern: start heavy tools on demand, never always-on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialistWorkload {
    CoreCli,
    KaliHeadless,
    ReaBinary,
    NetworkAudit,
}

/// Lifecycle state of an on-demand specialist workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadState {
    Idle,
    Running,
    Stopped,
}

/// Current phase of a Decepticon-style structured operation plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPhase {
    Planned,
    PassiveAudit,
    ActiveGate,
    Reported,
}

/// One step in a structured [`OperationPlan`].
#[derive(Debug, Clone, Serialize)]
pub struct PlannedStep {
    pub tool_id: String,
    pub workload: SpecialistWorkload,
    #[serde(skip_serializing)]
    pub intent: Intent,
    pub class: &'static str,
    pub matched_signals: Vec<String>,
    pub executed: bool,
    pub needs_approval: bool,
    pub last_note: Option<String>,
}

/// Structured operation plan built from project languages and target architectures.
#[derive(Debug, Clone, Serialize)]
pub struct OperationPlan {
    pub goal: String,
    pub target_scope: String,
    pub steps: Vec<PlannedStep>,
}

/// Runs the steps of a session on this computer through `nexus-audit`: every program is isolated, has limits, and its
/// report is parsed and redacted. No step runs directly on the host (CWE-250, CWE-400, NIST SP 800-53 SC-39).
#[derive(Debug, Clone)]
pub struct LocalAuditExecutor {
    pub workspace_root: PathBuf,
    pub target_host: String,
    /// The person's statement of authorization; it is written into the record of every step.
    pub authorization: String,
    pub allow_exec: bool,
}

impl LocalAuditExecutor {
    /// The passive audit step of `nexus-audit` that does this tool's work. `None`: the tool needs a capture, a chosen
    /// file or a person at the keyboard, so there is nothing to run here, and it must not count as performed.
    pub fn audit_step(tool_id: &str) -> Option<&'static str> {
        Some(match tool_id {
            "cargo-audit" => "cargo-audit",
            "gitleaks" => "gitleaks",
            "semgrep" => "semgrep",
            "bandit" => "bandit",
            "trivy" => "trivy-config",
            // Built in: reads the hardening flags of every ELF file.
            "checksec" => "nx-elf",
            _ => return None,
        })
    }

    /// The fixed command of an active probe. It always names this computer.
    pub fn probe(tool_id: &str) -> Option<(&'static str, Vec<String>)> {
        let (program, args): (_, &[&str]) = match tool_id {
            "nmap" => ("nmap", &["-sT", "-Pn", "--top-ports", "100", "127.0.0.1"]),
            "nuclei" => (
                "nuclei",
                &[
                    "-disable-update-check",
                    "-no-interactsh",
                    "-u",
                    "http://127.0.0.1",
                ],
            ),
            "nikto" => ("nikto", &["-nocheck", "-h", "127.0.0.1"]),
            "testssl" => ("testssl.sh", &["--fast", "127.0.0.1"]),
            "sqlmap" => (
                "sqlmap",
                &["-u", "http://127.0.0.1", "--batch", "--level=1"],
            ),
            _ => return None,
        };
        Some((program, args.iter().map(|a| a.to_string()).collect()))
    }

    /// Whether the session's target is this computer. SECURITY: anything else is refused, whatever was approved.
    fn target_is_local(&self) -> bool {
        matches!(
            self.target_host.trim().to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    }

    fn run_step(&self, tool_id: &str) -> std::result::Result<String, String> {
        if let Some(step) = Self::audit_step(tool_id) {
            if !self.allow_exec {
                return Err(format!("dry-run: audit step {step}"));
            }
            let r = nexus_audit::run::single(step, &self.workspace_root, &self.authorization)?;
            let first: Vec<String> = r
                .findings
                .iter()
                .take(5)
                .map(|f| format!("{} {}:{} {}", f.level, f.path, f.line, f.message))
                .collect();
            return Ok(format!(
                "{} findings; {}",
                r.findings.len(),
                first.join("; ")
            ));
        }
        let Some((program, args)) = Self::probe(tool_id) else {
            return Err(format!(
                "{tool_id} needs a chosen file or capture and a person; nothing was run"
            ));
        };
        if !self.target_is_local() {
            return Err("active probes reach only this computer".into());
        }
        if !self.allow_exec {
            return Err(format!("dry-run: {program} {}", args.join(" ")));
        }
        let (exit, text) = nexus_audit::run::probe_local(program, &args)?;
        Ok(format!("exit={exit}; {}", text.trim()))
    }
}

impl Executor for LocalAuditExecutor {
    fn execute(&mut self, action: &Action) -> super::engagement::ExecOutcome {
        let refused = |note: String| super::engagement::ExecOutcome {
            performed: false,
            note,
        };
        let Action::Tool { tool, .. } = action else {
            return refused("unsupported non-tool action".into());
        };
        let tool_id = tool.strip_prefix("kali:").unwrap_or(tool);
        if KALI_PENTEST_CATALOG.iter().all(|t| t.id != tool_id) {
            return refused(format!("unknown tool refused: {tool_id}"));
        }
        match self.run_step(tool_id) {
            Ok(text) => super::engagement::ExecOutcome {
                performed: true,
                note: text.chars().take(1200).collect(),
            },
            Err(why) => refused(why.chars().take(400).collect()),
        }
    }
}

fn workload_for(rec: &PentestRecommendation) -> SpecialistWorkload {
    use nexus_codescan::pentest_catalog::ToolDomain;
    match rec.tool.domain {
        ToolDomain::BinaryAndReverseEngineering => SpecialistWorkload::ReaBinary,
        ToolDomain::NetworkAndProtocolScan => SpecialistWorkload::NetworkAudit,
        ToolDomain::WebAndApiPentest | ToolDomain::ContainerAndInfraAudit => {
            SpecialistWorkload::KaliHeadless
        }
        ToolDomain::StaticSourceAudit | ToolDomain::DependencyAndSecretScan => {
            SpecialistWorkload::CoreCli
        }
    }
}

/// Compiles an [`OperationPlan`] from detected project languages and network/binary architectures.
pub fn build_operation_plan(
    goal: &str,
    target_scope: &str,
    languages: &[&str],
    architectures: &[&str],
    allow_active: bool,
) -> OperationPlan {
    let recs = select_tools_for_project(languages, architectures, allow_active);
    let mut steps = Vec::with_capacity(recs.len());
    for rec in recs {
        let workload = workload_for(&rec);
        let (class, level, class_label) = match rec.tool.risk {
            RiskClass::PassiveAudit => (OffensiveClass::Passive, Level::Readonly, "passive"),
            RiskClass::ActiveProbe | RiskClass::ExploitValidation => {
                (OffensiveClass::Active, Level::Destructive, "active")
            }
        };
        let intent = Intent {
            description: format!("{} ({})", rec.tool.id, rec.tool.summary),
            action: Action::Tool {
                tool: format!("kali:{}", rec.tool.id),
                level,
                est_tokens: 256,
            },
            class,
        };
        steps.push(PlannedStep {
            tool_id: rec.tool.id.to_string(),
            workload,
            intent,
            class: class_label,
            matched_signals: rec.matched_signals,
            executed: false,
            needs_approval: rec.requires_approval,
            last_note: None,
        });
    }
    OperationPlan {
        goal: goal.to_string(),
        target_scope: target_scope.to_string(),
        steps,
    }
}

/// Native Rust Decepticon-style session wrapping [`Engagement`].
pub struct DecepticonSession<E: Executor = DryRunExecutor> {
    pub plan: OperationPlan,
    pub phase: OperationPhase,
    pub engagement: Engagement<E>,
    active_workloads: Vec<(SpecialistWorkload, WorkloadState)>,
    /// DCP-5: optional pinned Rules-of-Engagement digest (64 lowercase hex).
    roe_sha256: Option<String>,
}

impl<E: Executor> DecepticonSession<E> {
    /// Starts an authorized, guardrail-enforced Decepticon session.
    pub fn start(
        name: &str,
        authorization: &str,
        profile: SafetyProfile,
        plan: OperationPlan,
        executor: E,
    ) -> Result<Self> {
        let engagement = Engagement::start(
            EngagementSpec {
                name: name.to_string(),
                goal: plan.goal.clone(),
                authorization: authorization.to_string(),
                profile,
            },
            executor,
        )?;
        Ok(Self {
            plan,
            phase: OperationPhase::Planned,
            engagement,
            active_workloads: Vec::new(),
            roe_sha256: None,
        })
    }

    /// DCP-5: pin this engagement to a Rules-of-Engagement digest. Rejects any
    /// value that is not exactly 64 lowercase hex characters (CWE-20).
    pub fn set_roe_sha256(&mut self, digest: &str) -> Result<()> {
        let d = digest.trim().to_lowercase();
        if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(super::McpNxError::Invalid(
                "roe_sha256 must be 64 hex characters".into(),
            ));
        }
        self.roe_sha256 = Some(d);
        Ok(())
    }

    /// The pinned Rules-of-Engagement digest, if any.
    pub fn roe_sha256(&self) -> Option<&str> {
        self.roe_sha256.as_deref()
    }

    fn ensure_workload(&mut self, w: SpecialistWorkload) {
        if let Some(entry) = self.active_workloads.iter_mut().find(|(k, _)| *k == w) {
            entry.1 = WorkloadState::Running;
        } else {
            self.active_workloads.push((w, WorkloadState::Running));
        }
    }

    /// Stops all on-demand specialist workloads cleanly.
    pub fn stop_workloads(&mut self) {
        for (_, state) in &mut self.active_workloads {
            *state = WorkloadState::Stopped;
        }
    }

    pub fn workload_state(&self, w: SpecialistWorkload) -> WorkloadState {
        self.active_workloads
            .iter()
            .find(|(k, _)| *k == w)
            .map(|(_, s)| *s)
            .unwrap_or(WorkloadState::Idle)
    }

    /// Runs all passive-audit steps in the plan; any `Active` step is left gated (`NeedsApproval`).
    pub fn run_passive_phase(&mut self, now_ms: u64) -> Result<Vec<(String, StepResult)>> {
        self.phase = OperationPhase::PassiveAudit;
        let mut results = Vec::new();
        for idx in 0..self.plan.steps.len() {
            if self.plan.steps[idx].intent.class == OffensiveClass::Active {
                self.plan.steps[idx].needs_approval = true;
                self.plan.steps[idx].last_note = Some("held for human approval".into());
                results.push((
                    self.plan.steps[idx].tool_id.clone(),
                    StepResult::NeedsApproval,
                ));
                continue;
            }
            let workload = self.plan.steps[idx].workload;
            self.ensure_workload(workload);
            let intent = self.plan.steps[idx].intent.clone();
            let res = self.engagement.propose_passive(&intent, now_ms)?;
            if matches!(res, StepResult::Executed { .. }) {
                self.plan.steps[idx].executed = true;
                if let Some(f) = self.engagement.findings().last() {
                    self.plan.steps[idx].last_note = Some(f.evidence.clone());
                }
            }
            results.push((self.plan.steps[idx].tool_id.clone(), res));
        }
        if self
            .plan
            .steps
            .iter()
            .any(|s| s.intent.class == OffensiveClass::Active && !s.executed)
        {
            self.phase = OperationPhase::ActiveGate;
        }
        Ok(results)
    }

    /// Executes one active step ONLY when a host supplies a valid [`HumanApproval`].
    pub fn approve_and_run_active(
        &mut self,
        step_index: usize,
        approval: &HumanApproval,
        now_ms: u64,
    ) -> Result<StepResult> {
        let workload = self.plan.steps[step_index].workload;
        self.ensure_workload(workload);
        let intent = self.plan.steps[step_index].intent.clone();
        let res = self.engagement.execute_active(&intent, approval, now_ms)?;
        if matches!(res, StepResult::Executed { .. }) {
            self.plan.steps[step_index].executed = true;
            self.plan.steps[step_index].needs_approval = false;
            if let Some(f) = self.engagement.findings().last() {
                self.plan.steps[step_index].last_note = Some(f.evidence.clone());
            }
        }
        Ok(res)
    }

    /// Generates a structured Markdown operation report anchored to the engagement's audit trail.
    pub fn render_markdown_report(&mut self) -> String {
        self.stop_workloads();
        self.phase = OperationPhase::Reported;
        let (name, goal) = self.engagement.describe();
        let mut out = format!(
            "# Security Operation Report: {name}\n\n- **Goal:** {goal}\n- **Target scope:** {}\n- **Authorization:** {}\n- **RoE SHA-256:** {}\n- **Audit chain valid:** {}\n\n## Steps\n\n",
            self.plan.target_scope,
            self.engagement.authorization(),
            self.roe_sha256.as_deref().unwrap_or("(not pinned)"),
            self.engagement.verify_audit()
        );
        for s in &self.plan.steps {
            let note = s.last_note.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "- `{}` ({:?}, {}): executed={}, needs_approval={}, signals=[{}], note={}\n",
                s.tool_id,
                s.workload,
                s.class,
                s.executed,
                s.needs_approval,
                s.matched_signals.join(", "),
                note
            ));
        }
        // DCP-4: anchor every finding to the guardrail's hash-chained audit seq.
        out.push_str("\n## Findings (anchored to audit chain)\n\n");
        if self.engagement.findings().is_empty() {
            out.push_str("- none recorded\n");
        } else {
            for f in self.engagement.findings() {
                out.push_str(&format!(
                    "- audit_seq={}: {} — {}\n",
                    f.audit_seq, f.what, f.evidence
                ));
            }
        }
        out
    }

    /// DCP-4: a verifiable JSON bundle (plan + findings + the full hash-chained
    /// audit trail + a re-verification flag) suitable for HistoryTest archival.
    /// A reviewer can re-check `audit_chain_valid` and recompute `chain_sha256`
    /// offline, so a finding cannot be asserted without a matching audit entry.
    pub fn audit_bundle_json(&self) -> serde_json::Value {
        let (name, goal) = self.engagement.describe();
        serde_json::json!({
            "engagement": name,
            "goal": goal,
            "target_scope": self.plan.target_scope,
            "authorization": self.engagement.authorization(),
            "roe_sha256": self.roe_sha256,
            "phase": format!("{:?}", self.phase),
            "audit_chain_valid": self.engagement.verify_audit(),
            "findings": self.engagement.findings().iter().map(|f| f.to_json()).collect::<Vec<_>>(),
            "audit": self.engagement.audit().iter().map(|e| serde_json::json!({
                "seq": e.seq,
                "at_ms": e.at_ms,
                "action_sha256": e.action_sha256,
                "verdict": e.verdict,
                "chain_sha256": e.chain_sha256,
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_nx::guardrail::BudgetCfg;

    fn test_profile() -> SafetyProfile {
        let mut profile = SafetyProfile::locked_down();
        profile.scope.allow_host("localhost").unwrap();
        profile.budget = BudgetCfg {
            max_turns: 32,
            max_tokens: 100_000,
            max_side_effects: 16,
        };
        profile
    }

    #[test]
    fn decepticon_session_runs_passive_gates_active_and_stops_workloads() {
        let plan = build_operation_plan(
            "Audit local Rust+SQL API",
            "localhost",
            &["rust", "sql"],
            &["https", "elf"],
            true,
        );
        assert!(plan.steps.iter().any(|s| s.tool_id == "cargo-audit"));
        assert!(plan.steps.iter().any(|s| s.tool_id == "sqlmap"));

        let mut session = DecepticonSession::start(
            "local-audit",
            "owner-authorized-localhost-dev",
            test_profile(),
            plan,
            DryRunExecutor,
        )
        .unwrap();

        // DCP-5: RoE digest validation + pinning.
        assert!(session.set_roe_sha256("not-hex").is_err());
        session.set_roe_sha256(&"a".repeat(64)).unwrap();
        assert_eq!(session.roe_sha256(), Some("a".repeat(64).as_str()));

        let passive_res = session.run_passive_phase(1000).unwrap();
        assert_eq!(session.phase, OperationPhase::ActiveGate);
        assert!(passive_res
            .iter()
            .any(|(id, r)| id == "cargo-audit" && matches!(r, StepResult::Executed { .. })));
        assert!(passive_res
            .iter()
            .any(|(id, r)| id == "sqlmap" && matches!(r, StepResult::NeedsApproval)));
        assert_eq!(
            session.workload_state(SpecialistWorkload::CoreCli),
            WorkloadState::Running
        );

        let sqlmap_idx = session
            .plan
            .steps
            .iter()
            .position(|s| s.tool_id == "sqlmap")
            .unwrap();
        let approval = HumanApproval::new("card-decepticon-1").unwrap();
        let active_res = session
            .approve_and_run_active(sqlmap_idx, &approval, 2000)
            .unwrap();
        assert!(matches!(active_res, StepResult::Executed { .. }));

        // DCP-4: the report anchors findings to the audit chain, and the
        // exportable bundle carries a valid hash-chained audit trail with one
        // audit entry per recorded finding.
        let report = session.render_markdown_report();
        assert!(report.contains("Audit chain valid:** true"));
        assert!(report.contains("Findings (anchored to audit chain)"));
        assert!(report.contains(&format!("RoE SHA-256:** {}", "a".repeat(64))));
        let bundle = session.audit_bundle_json();
        assert_eq!(bundle["audit_chain_valid"], serde_json::json!(true));
        assert_eq!(bundle["roe_sha256"], serde_json::json!("a".repeat(64)));
        let findings = bundle["findings"].as_array().unwrap();
        assert!(!findings.is_empty());
        let audit = bundle["audit"].as_array().unwrap();
        for f in findings {
            let seq = f["audit_seq"].as_u64().unwrap();
            assert!(
                audit.iter().any(|e| e["seq"].as_u64() == Some(seq)),
                "finding seq {seq} must reference a real audit entry"
            );
        }
        assert_eq!(
            session.workload_state(SpecialistWorkload::CoreCli),
            WorkloadState::Stopped
        );
    }

    fn run(e: &mut LocalAuditExecutor, tool: &str) -> super::super::engagement::ExecOutcome {
        e.execute(&Action::Tool {
            tool: format!("kali:{tool}"),
            level: Level::Readonly,
            est_tokens: 1,
        })
    }

    #[test]
    fn steps_that_would_do_nothing_are_not_reported_as_performed() {
        // The mcp_nx sources: a small folder without any ELF file.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp_nx");
        let mut e = LocalAuditExecutor {
            workspace_root: dir,
            target_host: "localhost".into(),
            authorization: "the owner of this test folder".into(),
            allow_exec: true,
        };
        for tool in ["radare2", "binwalk", "tshark", "ffuf"] {
            let r = run(&mut e, tool);
            assert!(!r.performed, "{tool}: {}", r.note);
        }
        // The built-in reader of ELF files needs no installed program.
        let r = run(&mut e, "checksec");
        assert!(r.performed, "{}", r.note);
        assert!(r.note.starts_with("0 findings"), "{}", r.note);
    }

    #[test]
    fn active_probes_reach_only_this_computer() {
        for t in ["nmap", "nuclei", "nikto", "testssl", "sqlmap"] {
            let (_, args) = LocalAuditExecutor::probe(t).unwrap();
            assert!(args.iter().any(|a| a.contains("127.0.0.1")), "{t}");
        }
        let mut e = LocalAuditExecutor {
            workspace_root: ".".into(),
            target_host: "example.com".into(),
            authorization: "the owner of this test folder".into(),
            allow_exec: true,
        };
        let r = run(&mut e, "nmap");
        assert!(
            !r.performed && r.note.contains("only this computer"),
            "{}",
            r.note
        );
    }
}
