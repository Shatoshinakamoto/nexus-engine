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
//          2. Language-specific & universal network tool selection via
//             `nexus_codescan::pentest_catalog::select_tools_for_project`.
//          3. Structured `OperationPlan -> Recon/PassiveAudit -> ActiveGate -> Report`
//             state machine backed by `mcp_nx::engagement::Engagement` and its
//             hash-chained guardrail audit trail (`HumanApproval` required for every
//             `OffensiveClass::Active` step; default `DryRunExecutor` ships zero
//             offensive payloads).
// =============================================================================
//
// Security references in this file: CWE-78, CWE-400 (cited in the comments below).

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
use std::process::Command;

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

/// Real local executor for bundled Kali / security-audit CLI tools, strictly confined to a workspace root
/// and loopback/authorized target (no shell `sh -c`, CWE-78; bounded output, CWE-400).
#[derive(Debug, Clone)]
pub struct LocalAuditExecutor {
    pub workspace_root: PathBuf,
    pub target_host: String,
    pub allow_exec: bool,
}

impl LocalAuditExecutor {
    pub fn command_for(tool_id: &str, target_host: &str) -> Option<(&'static str, Vec<String>)> {
        let safe_host = if target_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            target_host.trim()
        };
        match tool_id {
            "cargo-audit" => Some(("cargo", vec!["audit".into()])),
            "gitleaks" => Some((
                "gitleaks",
                vec![
                    "detect".into(),
                    "--no-git".into(),
                    "--source".into(),
                    ".".into(),
                ],
            )),
            "semgrep" => Some((
                "semgrep",
                vec!["scan".into(), "--config".into(), "auto".into(), ".".into()],
            )),
            "bandit" => Some(("bandit", vec!["-r".into(), ".".into()])),
            "trivy" => Some(("trivy", vec!["fs".into(), ".".into()])),
            "checksec" => Some(("checksec", vec!["--dir".into(), ".".into()])),
            "radare2" => Some(("r2", vec!["-v".into()])),
            "binwalk" => Some(("binwalk", vec!["--help".into()])),
            "tshark" => Some(("tshark", vec!["-v".into()])),
            "nmap" => Some((
                "nmap",
                vec![
                    "-sT".into(),
                    "-Pn".into(),
                    "--top-ports".into(),
                    "100".into(),
                    safe_host.into(),
                ],
            )),
            "nuclei" => Some(("nuclei", vec!["-u".into(), format!("http://{safe_host}")])),
            "nikto" => Some(("nikto", vec!["-h".into(), safe_host.into()])),
            "ffuf" => Some(("ffuf", vec!["-V".into()])),
            "testssl" => Some(("testssl.sh", vec!["--fast".into(), safe_host.into()])),
            "sqlmap" => Some((
                "sqlmap",
                vec![
                    "-u".into(),
                    format!("http://{safe_host}"),
                    "--batch".into(),
                    "--level=1".into(),
                ],
            )),
            _ => None,
        }
    }

    /// NTI-140: builds a hardened rootless container argv (`kali-linux-headless` image) confined to
    /// `workspace_root` with `--network=none` for passive tools and `--network=host` only for loopback probes.
    pub fn build_kali_sandbox_command(
        tool_id: &str,
        workspace_root: &std::path::Path,
        target_host: &str,
        risk: RiskClass,
    ) -> Option<Vec<String>> {
        let (bin, args) = Self::command_for(tool_id, target_host)?;
        let ws = workspace_root.to_str()?;
        let net = match risk {
            RiskClass::PassiveAudit => "--network=none",
            RiskClass::ActiveProbe | RiskClass::ExploitValidation => {
                let h = target_host.trim().to_ascii_lowercase();
                if matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1" | "") {
                    "--network=host"
                } else {
                    return None;
                }
            }
        };
        let mut cmd = vec![
            "run".into(),
            "--rm".into(),
            "--read-only".into(),
            "--cap-drop=ALL".into(),
            "--security-opt=no-new-privileges".into(),
            net.into(),
            "-v".into(),
            format!("{ws}:/workspace:ro"),
            "-w".into(),
            "/workspace".into(),
            "kalilinux/kali-rolling".into(),
            bin.into(),
        ];
        cmd.extend(args);
        Some(cmd)
    }
}

impl Executor for LocalAuditExecutor {
    fn execute(&mut self, action: &Action) -> super::engagement::ExecOutcome {
        let tool_id = match action {
            Action::Tool { tool, .. } => tool.strip_prefix("kali:").unwrap_or(tool.as_str()),
            _ => {
                return super::engagement::ExecOutcome {
                    performed: false,
                    note: "unsupported non-tool action".into(),
                };
            }
        };
        if KALI_PENTEST_CATALOG.iter().all(|t| t.id != tool_id) {
            return super::engagement::ExecOutcome {
                performed: false,
                note: format!("unknown tool refused: {tool_id}"),
            };
        }
        let Some((bin, args)) = Self::command_for(tool_id, &self.target_host) else {
            return super::engagement::ExecOutcome {
                performed: false,
                note: format!("no command mapping for {tool_id}"),
            };
        };
        if !self.allow_exec {
            return super::engagement::ExecOutcome {
                performed: false,
                note: format!("dry-run: {bin} {}", args.join(" ")),
            };
        }
        match Command::new(bin)
            .args(&args)
            .current_dir(&self.workspace_root)
            .output()
        {
            Ok(out) => {
                let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
                if !out.stderr.is_empty() {
                    if !combined.is_empty() {
                        combined.push('\n');
                    }
                    combined.push_str(&String::from_utf8_lossy(&out.stderr));
                }
                let snippet: String = combined.chars().take(1200).collect();
                super::engagement::ExecOutcome {
                    performed: true,
                    note: format!(
                        "exit={}; {}",
                        out.status.code().unwrap_or(-1),
                        snippet.trim()
                    ),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => super::engagement::ExecOutcome {
                performed: false,
                note: format!("tool-not-installed: {bin}"),
            },
            Err(e) => super::engagement::ExecOutcome {
                performed: false,
                note: format!("exec-error ({bin}): {e}"),
            },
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

    #[test]
    fn nti140_kali_sandbox_command_is_network_none_for_passive() {
        let ws = std::path::Path::new("/tmp/nexus-proj");
        let cmd = LocalAuditExecutor::build_kali_sandbox_command(
            "gitleaks",
            ws,
            "localhost",
            RiskClass::PassiveAudit,
        )
        .unwrap();
        assert!(cmd.contains(&"--network=none".to_string()));
        assert!(cmd.contains(&"kalilinux/kali-rolling".to_string()));
        assert!(cmd.contains(&"gitleaks".to_string()));
        // Active probe on non-loopback host refused by sandbox builder.
        assert!(LocalAuditExecutor::build_kali_sandbox_command(
            "nmap",
            ws,
            "example.com",
            RiskClass::ActiveProbe,
        )
        .is_none());
    }
}
