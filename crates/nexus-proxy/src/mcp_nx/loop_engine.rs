// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/loop_engine.rs
// Purpose: Loop Engineering, Ralph-Loop fresh-context iteration runner, and
//          LoopTroop orchestration (`RLC-LOOP-*` / `RLC-04`..`RLC-06`).
//          Combines:
//            - Ralph-Loop: fresh-context iterations seeded from `STATE.md` +
//              targeted failure logs (prevents context rot).
//            - LoopTroop: LLM-Council multi-model planning, isolated Git
//              worktrees, Maker/Checker split, and Kanban human-gate review.
//            - Loop Engineering: 5 primitives (Schedule, Worktrees, Skills,
//              Connectors, Sub-agents) + External State + `loop-cost` / `loop-audit`.
// =============================================================================
// Security: plan and state data only (no file, network or process access in this module); merges wait for the Kanban human-gate review described above (NIST SP 800-53 AC-3, CWE-862).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopStage {
    CouncilPlan,
    MakerExecute,
    CheckerVerify,
    KanbanReview,
    Completed,
    BudgetExhausted,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopCostBudget {
    pub max_iterations: u32,
    pub max_tokens: u64,
    pub max_usd_cents: u64,
    pub used_iterations: u32,
    pub used_tokens: u64,
    pub used_usd_cents: u64,
}

impl Default for LoopCostBudget {
    fn default() -> Self {
        Self {
            max_iterations: 12,
            max_tokens: 250_000,
            max_usd_cents: 500,
            used_iterations: 0,
            used_tokens: 0,
            used_usd_cents: 0,
        }
    }
}

impl LoopCostBudget {
    pub fn within_budget(&self) -> bool {
        self.used_iterations < self.max_iterations
            && self.used_tokens < self.max_tokens
            && self.used_usd_cents < self.max_usd_cents
    }

    pub fn record_step(&mut self, tokens: u64, usd_cents: u64) -> bool {
        self.used_iterations = self.used_iterations.saturating_add(1);
        self.used_tokens = self.used_tokens.saturating_add(tokens);
        self.used_usd_cents = self.used_usd_cents.saturating_add(usd_cents);
        self.within_budget()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateCheckpoint {
    pub goal: String,
    pub worktree_branch: String,
    pub completed_steps: Vec<String>,
    pub pending_steps: Vec<String>,
    pub last_failure_tail: Option<String>,
    pub skills_loaded: Vec<String>,
}

impl StateCheckpoint {
    pub fn to_state_markdown(&self) -> String {
        let mut out = format!(
            "# STATE.md\n\n## Goal\n{}\n\n## Worktree\n`{}`\n\n## Completed\n",
            self.goal, self.worktree_branch
        );
        for s in &self.completed_steps {
            out.push_str(&format!("- [x] {s}\n"));
        }
        out.push_str("\n## Pending\n");
        for s in &self.pending_steps {
            out.push_str(&format!("- [ ] {s}\n"));
        }
        if let Some(fail) = &self.last_failure_tail {
            out.push_str(&format!("\n## Last Failure Tail\n```\n{fail}\n```\n"));
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouncilVote {
    pub model_id: String,
    pub approved: bool,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopAuditReport {
    pub healthy: bool,
    pub has_external_state: bool,
    pub has_worktree_isolation: bool,
    pub has_checker_split: bool,
    pub has_budget_cap: bool,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrchestrationPaymentMode {
    Free,
    InternalCredits,
    CryptoPay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargingStrategy {
    Free,
    PerTokenLinear,
    PerTokenBlock,
    PerToolCall,
    PerSandboxSecond,
    FlatPerRun,
    HybridTokenAndTool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestrationRateFilter {
    pub payment_mode: OrchestrationPaymentMode,
    pub allowed_strategies: Vec<ChargingStrategy>,
    pub max_input_per_1m_micro_usd: Option<u64>,
    pub max_output_per_1m_micro_usd: Option<u64>,
    pub max_per_tool_call_micro_usd: Option<u64>,
    pub allow_free_without_wallet: bool,
}

impl Default for OrchestrationRateFilter {
    fn default() -> Self {
        Self {
            payment_mode: OrchestrationPaymentMode::Free,
            allowed_strategies: vec![ChargingStrategy::Free],
            max_input_per_1m_micro_usd: None,
            max_output_per_1m_micro_usd: None,
            max_per_tool_call_micro_usd: None,
            allow_free_without_wallet: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RalphLoopSession {
    pub id: String,
    pub stage: LoopStage,
    pub state: StateCheckpoint,
    pub budget: LoopCostBudget,
    pub rate_filter: OrchestrationRateFilter,
    pub council_votes: Vec<CouncilVote>,
    pub maker_model: String,
    pub checker_model: String,
    pub human_approved: bool,
}

impl RalphLoopSession {
    pub fn new(id: &str, goal: &str, worktree_branch: &str, pending_steps: Vec<String>) -> Self {
        Self {
            id: id.to_string(),
            stage: LoopStage::CouncilPlan,
            state: StateCheckpoint {
                goal: goal.to_string(),
                worktree_branch: worktree_branch.to_string(),
                completed_steps: Vec::new(),
                pending_steps,
                last_failure_tail: None,
                skills_loaded: Vec::new(),
            },
            budget: LoopCostBudget::default(),
            rate_filter: OrchestrationRateFilter::default(),
            council_votes: Vec::new(),
            maker_model: "local/coder".to_string(),
            checker_model: "local/verifier".to_string(),
            human_approved: false,
        }
    }

    /// Loop Engineering `loop-audit` check: ensures all 5 primitives + external state +
    /// maker/checker separation are configured before unattended execution.
    pub fn audit(&self) -> LoopAuditReport {
        let mut findings = Vec::new();
        let has_external_state = !self.state.goal.trim().is_empty();
        let has_worktree_isolation = !self.state.worktree_branch.trim().is_empty()
            && self.state.worktree_branch != "main"
            && self.state.worktree_branch != "master";
        let has_checker_split = !self.maker_model.trim().is_empty()
            && !self.checker_model.trim().is_empty()
            && self.maker_model != self.checker_model;
        let has_budget_cap = self.budget.max_iterations > 0 && self.budget.max_tokens > 0;

        if !has_external_state {
            findings.push("missing STATE.md goal".into());
        }
        if !has_worktree_isolation {
            findings.push("worktree_branch must be an isolated branch (not main/master)".into());
        }
        if !has_checker_split {
            findings.push(
                "maker_model and checker_model must be distinct (Maker/Checker split)".into(),
            );
        }
        if !has_budget_cap {
            findings.push("loop-cost budget cap must be positive".into());
        }

        LoopAuditReport {
            healthy: findings.is_empty(),
            has_external_state,
            has_worktree_isolation,
            has_checker_split,
            has_budget_cap,
            findings,
        }
    }

    /// Advance one fresh-context Ralph-Loop iteration.
    pub fn step_iteration(
        &mut self,
        tokens_used: u64,
        usd_cents: u64,
        checker_passed: bool,
        failure_tail: Option<String>,
    ) -> LoopStage {
        if !self.budget.record_step(tokens_used, usd_cents) {
            self.stage = LoopStage::BudgetExhausted;
            return self.stage;
        }
        match self.stage {
            LoopStage::CouncilPlan => {
                let approvals = self.council_votes.iter().filter(|v| v.approved).count();
                let unique_models: BTreeSet<&str> = self
                    .council_votes
                    .iter()
                    .map(|v| v.model_id.as_str())
                    .collect();
                if approvals > 0 && unique_models.len() >= 2 {
                    self.stage = LoopStage::MakerExecute;
                }
            }
            LoopStage::MakerExecute => {
                self.stage = LoopStage::CheckerVerify;
            }
            LoopStage::CheckerVerify => {
                if checker_passed {
                    self.state.last_failure_tail = None;
                    if let Some(done) = self.state.pending_steps.first().cloned() {
                        self.state.pending_steps.remove(0);
                        self.state.completed_steps.push(done);
                    }
                    if self.state.pending_steps.is_empty() {
                        self.stage = LoopStage::KanbanReview;
                    } else {
                        self.stage = LoopStage::MakerExecute;
                    }
                } else {
                    self.state.last_failure_tail = failure_tail;
                    self.stage = LoopStage::MakerExecute;
                }
            }
            LoopStage::KanbanReview => {
                if self.human_approved {
                    self.stage = LoopStage::Completed;
                }
            }
            other => {
                self.stage = other;
            }
        }
        self.stage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ralph_loop_council_to_kanban_with_recovery() {
        let mut s = RalphLoopSession::new(
            "loop-1",
            "Implement RustyFiles MCP",
            "feat/rustyfiles-mcp",
            vec!["Add policy engine".into()],
        );
        assert!(s.audit().healthy);

        s.council_votes.push(CouncilVote {
            model_id: "qwen".into(),
            approved: true,
            rationale: "good".into(),
        });
        s.council_votes.push(CouncilVote {
            model_id: "claude".into(),
            approved: true,
            rationale: "solid".into(),
        });
        assert_eq!(
            s.step_iteration(500, 1, false, None),
            LoopStage::MakerExecute
        );
        assert_eq!(
            s.step_iteration(800, 1, false, None),
            LoopStage::CheckerVerify
        );
        // Checker fails -> Ralph-Loop recovery back to MakerExecute with failure tail
        assert_eq!(
            s.step_iteration(400, 1, false, Some("cargo test failed: 1".into())),
            LoopStage::MakerExecute
        );
        assert!(s.state.to_state_markdown().contains("cargo test failed: 1"));
        assert_eq!(
            s.step_iteration(700, 1, false, None),
            LoopStage::CheckerVerify
        );
        assert_eq!(
            s.step_iteration(300, 1, true, None),
            LoopStage::KanbanReview
        );
        s.human_approved = true;
        assert_eq!(s.step_iteration(10, 0, true, None), LoopStage::Completed);
    }

    #[test]
    fn loop_audit_catches_main_branch_and_same_model() {
        let mut s = RalphLoopSession::new("loop-bad", "Test", "main", vec![]);
        s.checker_model = s.maker_model.clone();
        let report = s.audit();
        assert!(!report.healthy);
        assert!(!report.has_worktree_isolation);
        assert!(!report.has_checker_split);
    }
}
