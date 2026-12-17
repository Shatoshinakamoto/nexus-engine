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

use super::engagement::{
    DryRunExecutor, Engagement, EngagementSpec, Executor, HumanApproval, Intent, OffensiveClass,
    StepResult,
};
use super::guardrail::{Action, Level, SafetyProfile};
use super::Result;
use nexus_codescan::pentest_catalog::{select_tools_for_project, PentestRecommendation, RiskClass};
use serde::Serialize;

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
#[derive(Debug, Clone)]
pub struct PlannedStep {
    pub tool_id: String,
    pub workload: SpecialistWorkload,
    pub intent: Intent,
    pub matched_signals: Vec<String>,
    pub executed: bool,
    pub needs_approval: bool,
}

/// Structured operation plan built from project languages and target architectures.
#[derive(Debug, Clone)]
pub struct OperationPlan {
    pub goal: String,
    pub target_scope: String,
    pub steps: Vec<PlannedStep>,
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
        let (class, level) = match rec.tool.risk {
            RiskClass::PassiveAudit => (OffensiveClass::Passive, Level::Readonly),
            RiskClass::ActiveProbe | RiskClass::ExploitValidation => {
                (OffensiveClass::Active, Level::Destructive)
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
            matched_signals: rec.matched_signals,
            executed: false,
            needs_approval: rec.requires_approval,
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
        })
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
        }
        Ok(res)
    }

    /// Generates a structured Markdown operation report anchored to the engagement's audit trail.
    pub fn render_markdown_report(&mut self) -> String {
        self.stop_workloads();
        self.phase = OperationPhase::Reported;
        let (name, goal) = self.engagement.describe();
        let mut out = format!(
            "# Security Operation Report: {name}\n\n- **Goal:** {goal}\n- **Target scope:** {}\n- **Authorization:** {}\n- **Audit chain valid:** {}\n\n## Steps\n\n",
            self.plan.target_scope,
            self.engagement.authorization(),
            self.engagement.verify_audit()
        );
        for s in &self.plan.steps {
            out.push_str(&format!(
                "- `{}` ({:?}): executed={}, needs_approval={}, signals=[{}]\n",
                s.tool_id,
                s.workload,
                s.executed,
                s.needs_approval,
                s.matched_signals.join(", ")
            ));
        }
        out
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

        let report = session.render_markdown_report();
        assert!(report.contains("Audit chain valid:** true"));
        assert_eq!(
            session.workload_state(SpecialistWorkload::CoreCli),
            WorkloadState::Stopped
        );
    }
}
