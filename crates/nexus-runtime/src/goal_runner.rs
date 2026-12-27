//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/goal_runner.rs
// Purpose: Policy-driven autonomous overnight goal runner (fourth mode CAP-438, Domain XI,
//          2026-12-08). A `/goal` (one agent) or `/teamwork` (several agents taking turns) run is
//          only started from a SIGNED Overnight Goal Envelope:
//            { goal, max_wall_hours, max_watt_hours, max_steps, allowed_tools,
//              staging_branch_only, stop_on_all_tests_green }
//          The runner enforces every field on every step: a tool outside the allow-list, a write
//          to a non-staging branch, a wall-clock, energy or step budget overrun all stop the run
//          (fail closed) before the action executes; the run stops by itself once all tests are
//          green when the envelope asks for that.
//
// Inputs:  the envelope + Ed25519 provenance binding (untrusted until verified against the
//          owner's trusted key), agent proposals (untrusted), an energy meter (Wh so far).
// Outputs: `GoalReport` (stop reason, steps executed, refusals, energy and time used).
// Security controls:
//   - NIST AC-3 / CWE-862 / CWE-347: no run without a valid signature from a trusted key; any
//     change to the envelope after signing breaks it.
//   - Least privilege (NIST AC-6): deny-by-default tool allow-list; `staging_branch_only` limits
//     writes to `staging/...` branches (no destructive edits on main).
//   - CWE-400 / CWE-770: hard caps on wall time, energy, steps; checked BEFORE each action.
//   - CWE-117: refusal reasons are fixed labels plus sanitized names.
// Dependencies: in-crate `fourth_mode_grid` provenance helpers (ring Ed25519), serde.
// =============================================================================

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_grid::{bind_provenance, verify_provenance, ProvenanceBinding};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("goal runner: {m}"))
}

/// Tool classes an envelope can allow.
pub const TOOL_CLASSES: [&str; 5] = [
    "readonly",
    "sandbox_test",
    "edit_staging",
    "network_fetch",
    "shell",
];

/// The signed overnight policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoalEnvelope {
    pub goal: String,
    pub max_wall_hours: f64,
    pub max_watt_hours: f64,
    pub max_steps: u32,
    pub allowed_tools: Vec<String>,
    pub staging_branch_only: bool,
    pub stop_on_all_tests_green: bool,
}

impl GoalEnvelope {
    /// Field checks: goal 1..=4096 bytes, budgets finite and positive (wall <= 24 h, energy <=
    /// 10 kWh), steps 1..=100_000, tools from `TOOL_CLASSES` only.
    pub fn validate(&self) -> Result<()> {
        if self.goal.is_empty() || self.goal.len() > 4096 {
            return Err(bad("goal must be 1..=4096 bytes"));
        }
        if !(self.max_wall_hours.is_finite()
            && self.max_wall_hours > 0.0
            && self.max_wall_hours <= 24.0)
        {
            return Err(bad("max_wall_hours must be in (0, 24]"));
        }
        if !(self.max_watt_hours.is_finite()
            && self.max_watt_hours > 0.0
            && self.max_watt_hours <= 10_000.0)
        {
            return Err(bad("max_watt_hours must be in (0, 10000]"));
        }
        if self.max_steps == 0 || self.max_steps > 100_000 {
            return Err(bad("max_steps must be 1..=100000"));
        }
        if self
            .allowed_tools
            .iter()
            .any(|t| !TOOL_CLASSES.contains(&t.as_str()))
        {
            return Err(bad("unknown tool class in allowed_tools"));
        }
        Ok(())
    }

    /// Signs the envelope with the owner's Ed25519 key (PKCS#8).
    pub fn sign(&self, pkcs8: &[u8]) -> Result<ProvenanceBinding> {
        self.validate()?;
        bind_provenance(self, pkcs8)
    }
}

/// One proposed action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    /// Tool class (must be allowed).
    pub tool: String,
    /// Branch written to, for edits.
    pub branch: Option<String>,
    pub detail: String,
}

/// What an executed action reported.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StepResult {
    pub all_tests_green: bool,
}

/// One agent of the run.
pub trait GoalAgent {
    /// Next action, or None when the agent has nothing left.
    fn propose(&mut self, goal: &str, step: u32) -> Option<Action>;
    /// Executes an action the runner allowed.
    fn execute(&mut self, action: &Action) -> StepResult;
}

/// Why the run stopped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    AllTestsGreen,
    AgentsDone,
    StepBudget,
    WallBudget,
    EnergyBudget,
    ToolRefused,
    BranchRefused,
}

/// Run outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoalReport {
    pub stop: StopReason,
    pub executed: u32,
    /// The refused action, if the run stopped on one.
    pub refused: Option<Action>,
    pub watt_hours: f64,
    pub wall_ms: u64,
    /// Agent index that executed each step (teamwork order).
    pub by_agent: Vec<usize>,
}

/// Runs the envelope. `trusted_key_hex` is the owner's Ed25519 public key; `energy_wh` returns
/// the energy used since the start (RAPL / battery meter); `clock` returns elapsed time (the real
/// clock in production, a test clock in tests).
pub fn run_goal(
    env: &GoalEnvelope,
    sig: &ProvenanceBinding,
    trusted_key_hex: &str,
    agents: &mut [&mut dyn GoalAgent],
    energy_wh: &mut dyn FnMut() -> f64,
    clock: &mut dyn FnMut() -> Duration,
) -> Result<GoalReport> {
    // SECURITY: no run without the owner's signature over exactly this envelope (CWE-347).
    env.validate()?;
    verify_provenance(env, sig, trusted_key_hex)?;
    if agents.is_empty() || agents.len() > 16 {
        return Err(bad("1..=16 agents"));
    }
    let max_wall = Duration::from_secs_f64(env.max_wall_hours * 3600.0);
    let mut rep = GoalReport {
        stop: StopReason::AgentsDone,
        executed: 0,
        refused: None,
        watt_hours: 0.0,
        wall_ms: 0,
        by_agent: Vec::new(),
    };
    let mut idle_agents = 0usize;
    let mut turn = 0usize;
    loop {
        let wall = clock();
        let wh = energy_wh();
        rep.wall_ms = wall.as_millis() as u64;
        rep.watt_hours = if wh.is_finite() { wh } else { f64::INFINITY };
        // SECURITY: budgets are checked before every action (CWE-400).
        if wall >= max_wall {
            rep.stop = StopReason::WallBudget;
            return Ok(rep);
        }
        if !(rep.watt_hours < env.max_watt_hours) {
            rep.stop = StopReason::EnergyBudget;
            return Ok(rep);
        }
        if rep.executed >= env.max_steps {
            rep.stop = StopReason::StepBudget;
            return Ok(rep);
        }
        let i = turn % agents.len();
        turn += 1;
        let Some(action) = agents[i].propose(&env.goal, rep.executed) else {
            idle_agents += 1;
            if idle_agents >= agents.len() {
                rep.stop = StopReason::AgentsDone;
                return Ok(rep);
            }
            continue;
        };
        idle_agents = 0;
        // SECURITY: deny by default (NIST AC-6).
        if !env.allowed_tools.contains(&action.tool) {
            rep.stop = StopReason::ToolRefused;
            rep.refused = Some(action);
            return Ok(rep);
        }
        if env.staging_branch_only {
            if let Some(b) = &action.branch {
                if !b.starts_with("staging/") || b.contains("..") || b.len() > 200 {
                    rep.stop = StopReason::BranchRefused;
                    rep.refused = Some(action);
                    return Ok(rep);
                }
            }
        }
        let r = agents[i].execute(&action);
        rep.executed += 1;
        rep.by_agent.push(i);
        if env.stop_on_all_tests_green && r.all_tests_green {
            rep.stop = StopReason::AllTestsGreen;
            rep.watt_hours = energy_wh();
            rep.wall_ms = clock().as_millis() as u64;
            return Ok(rep);
        }
    }
}

/// The real clock from `start`.
pub fn wall_clock(start: Instant) -> impl FnMut() -> Duration {
    move || start.elapsed()
}
