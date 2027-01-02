// =============================================================================
// File: crates/nexus-runtime/src/wait_dag_scheduler.rs
// Purpose: `WAIT-03..06`, `RTM-15`, and `SWP-17` non-interrupting multi-timer
//          parallel workflow planner (`<= 900 s` cap per timer, up to `32`
//          parallel timers per session, Little's-Law `L = lambda * W` station
//          WIP bound, automatic ready DAG route & P2P map-merge subtask
//          selection while timers tick, and portable `nexus.wait_state.v1`
//          JSON snapshot envelope for `nexus-p2p-network` interop).
// Security: CWE-20 (Timer/ID Bounds), CWE-400 (Bounded Branch/Timer/Subtask Caps),
//           CCR-1 (foreground isolation: interrupting branches skipped).
// =============================================================================

//! `WAIT-03..06`, `RTM-15`, and `SWP-17` non-interrupting WaitDAG planner.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::workflow_stations::{
    plan_pipeline, StationConfig, StationKind, StationPlan, MAX_STATION_WIP,
};

/// Hard `900 s` (15 min) cap on `WaitBoard` timers.
pub const MAX_WAIT_TIMER_SECS: u64 = 900;
/// Maximum branches per scheduling call.
pub const MAX_WAIT_BRANCHES: usize = 128;
/// Maximum parallel wait timers allowed per session in the `WAIT-03..06` planner.
pub const MAX_PARALLEL_TIMERS_PER_SESSION: usize = 32;
/// Maximum subtasks accepted in one workflow planning call.
pub const MAX_SUBTASKS_PER_PLAN: usize = 128;
/// Portable schema identifier for `nexus-p2p-network` interop (`WAIT-06`).
pub const WAIT_STATE_SCHEMA_V1: &str = "nexus.wait_state.v1";

/// Branch execution state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchState {
    Waiting,
    Ready,
    Running,
    Blocked,
    Done,
}

/// A sibling branch in the `WaitBoard` DAG.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitBranch {
    pub branch_id: String,
    pub state: BranchState,
    pub priority: u32,
    pub timer_remaining_secs: u64,
    pub interrupts_foreground: bool,
}

/// Result of selecting the next non-interrupting sibling branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitDagDecision {
    pub selected_branch_id: Option<String>,
    pub ticking_waiting_branches: usize,
    pub skipped_interrupting_branches: usize,
}

/// Kind of parallel subtask schedulable while wait timers tick (`SWP-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubtaskKind {
    DagRoute,
    P2pMapMerge,
}

/// Active or completed parallel wait timer descriptor (`<= 900 s`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitTimerSpec {
    pub timer_id: String,
    pub duration_secs: u64,
    pub remaining_secs: u64,
    #[serde(default)]
    pub wake_on: Vec<String>,
    pub active: bool,
}

/// Independent DAG route or P2P map-merge subtask eligible while timers tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParallelSubtask {
    pub subtask_id: String,
    pub kind: SubtaskKind,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub blocked_by_timers: Vec<String>,
    pub priority: u32,
    pub interrupts_foreground: bool,
    pub completed: bool,
}

/// Input to `plan_parallel_wait_workflow` (`WAIT-03..06`, `RTM-15`, `SWP-17`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowPlanRequest {
    pub session_id: String,
    pub timers: Vec<WaitTimerSpec>,
    pub subtasks: Vec<ParallelSubtask>,
    pub arrival_rate_per_hour: f64,
    pub planner_service_ms: f64,
    pub writer_service_ms: f64,
    pub test_runner_service_ms: f64,
    pub station_concurrency: usize,
}

/// Portable `nexus.wait_state.v1` JSON snapshot envelope (`WAIT-06` / P2P interop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitStateEnvelopeV1 {
    pub schema: String,
    pub session_id: String,
    pub exported_at_ms: u64,
    pub max_timer_secs: u64,
    pub max_parallel_timers: usize,
    pub active_timers: Vec<WaitTimerSpec>,
    pub ready_subtask_ids: Vec<String>,
    pub station_wip_bound: usize,
}

/// Output plan from `plan_parallel_wait_workflow`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitDagWorkflowPlan {
    pub session_id: String,
    pub active_timer_count: usize,
    pub ready_subtask_ids: Vec<String>,
    pub p2p_map_merge_ready_ids: Vec<String>,
    pub skipped_interrupting_ids: Vec<String>,
    pub station_wip_bound: usize,
    pub station_plans: Vec<StationPlan>,
    pub bottleneck_station: StationKind,
    pub stalls_llm_generation: bool,
    pub snapshot_envelope: WaitStateEnvelopeV1,
}

fn is_valid_wait_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Selects the highest-priority `Ready` sibling branch that does not interrupt
/// the foreground (`CCR-1`), while validating `<= 900 s` timer caps.
pub fn select_next_sibling_branch(branches: &[WaitBranch]) -> Result<WaitDagDecision, String> {
    if branches.len() > MAX_WAIT_BRANCHES {
        return Err(format!("branch count exceeds {} cap", MAX_WAIT_BRANCHES));
    }

    let mut ticking_waiting_branches = 0usize;
    let mut skipped_interrupting_branches = 0usize;
    let mut best: Option<&WaitBranch> = None;

    for b in branches {
        if b.branch_id.is_empty() {
            return Err("branch_id must not be empty".to_string());
        }
        if b.timer_remaining_secs > MAX_WAIT_TIMER_SECS {
            return Err(format!(
                "branch '{}' timer_remaining_secs {} exceeds {} s cap",
                b.branch_id, b.timer_remaining_secs, MAX_WAIT_TIMER_SECS
            ));
        }
        if b.state == BranchState::Waiting && b.timer_remaining_secs > 0 {
            ticking_waiting_branches += 1;
        }
        if b.state == BranchState::Ready {
            if b.interrupts_foreground {
                skipped_interrupting_branches += 1;
                continue;
            }
            best = match best {
                None => Some(b),
                Some(cur) => {
                    if b.priority > cur.priority
                        || (b.priority == cur.priority && b.branch_id < cur.branch_id)
                    {
                        Some(b)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
    }

    Ok(WaitDagDecision {
        selected_branch_id: best.map(|b| b.branch_id.clone()),
        ticking_waiting_branches,
        skipped_interrupting_branches,
    })
}

/// Plans parallel non-interrupting DAG routes and P2P map-merge subtasks while
/// up to `32` timers (`<= 900 s` each) tick, sized with Little's Law (`L = lambda * W`).
pub fn plan_parallel_wait_workflow(
    req: &WorkflowPlanRequest,
    now_ms: u64,
) -> Result<WaitDagWorkflowPlan, String> {
    if !is_valid_wait_id(&req.session_id) {
        return Err("session_id must be 1..=128 ASCII [a-zA-Z0-9._-] chars".to_string());
    }
    if req.timers.len() > MAX_PARALLEL_TIMERS_PER_SESSION {
        return Err(format!(
            "parallel timer count {} exceeds {} cap",
            req.timers.len(),
            MAX_PARALLEL_TIMERS_PER_SESSION
        ));
    }
    if req.subtasks.len() > MAX_SUBTASKS_PER_PLAN {
        return Err(format!(
            "subtask count {} exceeds {} cap",
            req.subtasks.len(),
            MAX_SUBTASKS_PER_PLAN
        ));
    }

    let mut active_timers = Vec::new();
    let mut active_timer_ids = BTreeSet::new();
    let mut seen_timer_ids = BTreeSet::new();
    for t in &req.timers {
        if !is_valid_wait_id(&t.timer_id) {
            return Err("invalid timer_id".to_string());
        }
        if !seen_timer_ids.insert(t.timer_id.as_str()) {
            return Err(format!("duplicate timer_id '{}'", t.timer_id));
        }
        if t.duration_secs == 0 || t.duration_secs > MAX_WAIT_TIMER_SECS {
            return Err(format!(
                "timer '{}' duration_secs {} must be within 1..={MAX_WAIT_TIMER_SECS}",
                t.timer_id, t.duration_secs
            ));
        }
        if t.remaining_secs > MAX_WAIT_TIMER_SECS || t.remaining_secs > t.duration_secs {
            return Err(format!(
                "timer '{}' remaining_secs {} exceeds duration or {MAX_WAIT_TIMER_SECS} s cap",
                t.timer_id, t.remaining_secs
            ));
        }
        if t.active {
            active_timer_ids.insert(t.timer_id.as_str());
            active_timers.push(t.clone());
        }
    }

    let stations = vec![
        StationConfig {
            kind: StationKind::Planner,
            service_ms: req.planner_service_ms,
            concurrency: req.station_concurrency,
        },
        StationConfig {
            kind: StationKind::Writer,
            service_ms: req.writer_service_ms,
            concurrency: req.station_concurrency,
        },
        StationConfig {
            kind: StationKind::TestRunner,
            service_ms: req.test_runner_service_ms,
            concurrency: req.station_concurrency,
        },
    ];
    let pipeline = plan_pipeline(&stations, req.arrival_rate_per_hour).ok_or_else(|| {
        "invalid station timing, concurrency, or arrival_rate_per_hour".to_string()
    })?;
    let station_wip_bound = pipeline
        .stations
        .iter()
        .map(|s| s.recommended_wip)
        .max()
        .unwrap_or(1)
        .clamp(1, MAX_STATION_WIP);

    let completed_ids: BTreeSet<&str> = req
        .subtasks
        .iter()
        .filter(|s| s.completed)
        .map(|s| s.subtask_id.as_str())
        .collect();

    let mut ready_candidates: Vec<&ParallelSubtask> = Vec::new();
    let mut skipped_interrupting_ids = Vec::new();
    let mut seen_subtasks = BTreeSet::new();

    for task in &req.subtasks {
        if !is_valid_wait_id(&task.subtask_id) {
            return Err("invalid subtask_id".to_string());
        }
        if !seen_subtasks.insert(task.subtask_id.as_str()) {
            return Err(format!("duplicate subtask_id '{}'", task.subtask_id));
        }
        if task.completed {
            continue;
        }
        let deps_done = task
            .depends_on
            .iter()
            .all(|dep| completed_ids.contains(dep.as_str()));
        let timers_clear = task
            .blocked_by_timers
            .iter()
            .all(|tid| !active_timer_ids.contains(tid.as_str()));
        if !deps_done || !timers_clear {
            continue;
        }
        if task.interrupts_foreground {
            skipped_interrupting_ids.push(task.subtask_id.clone());
            continue;
        }
        ready_candidates.push(task);
    }

    ready_candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.subtask_id.cmp(&b.subtask_id))
    });
    ready_candidates.truncate(station_wip_bound);

    let ready_subtask_ids: Vec<String> = ready_candidates
        .iter()
        .map(|s| s.subtask_id.clone())
        .collect();
    let p2p_map_merge_ready_ids: Vec<String> = ready_candidates
        .iter()
        .filter(|s| s.kind == SubtaskKind::P2pMapMerge)
        .map(|s| s.subtask_id.clone())
        .collect();

    let snapshot_envelope = WaitStateEnvelopeV1 {
        schema: WAIT_STATE_SCHEMA_V1.to_string(),
        session_id: req.session_id.clone(),
        exported_at_ms: now_ms,
        max_timer_secs: MAX_WAIT_TIMER_SECS,
        max_parallel_timers: MAX_PARALLEL_TIMERS_PER_SESSION,
        active_timers: active_timers.clone(),
        ready_subtask_ids: ready_subtask_ids.clone(),
        station_wip_bound,
    };

    Ok(WaitDagWorkflowPlan {
        session_id: req.session_id.clone(),
        active_timer_count: active_timers.len(),
        ready_subtask_ids,
        p2p_map_merge_ready_ids,
        skipped_interrupting_ids,
        station_wip_bound,
        station_plans: pipeline.stations,
        bottleneck_station: pipeline.bottleneck,
        stalls_llm_generation: false,
        snapshot_envelope,
    })
}

/// Validates a portable `nexus.wait_state.v1` JSON snapshot envelope (`WAIT-06`).
pub fn validate_wait_state_envelope(env: &WaitStateEnvelopeV1) -> Result<(), String> {
    if env.schema != WAIT_STATE_SCHEMA_V1 {
        return Err(format!("schema must be '{WAIT_STATE_SCHEMA_V1}'"));
    }
    if !is_valid_wait_id(&env.session_id) {
        return Err("invalid session_id in wait state envelope".to_string());
    }
    if env.max_timer_secs != MAX_WAIT_TIMER_SECS {
        return Err(format!("max_timer_secs must be {MAX_WAIT_TIMER_SECS}"));
    }
    if env.max_parallel_timers != MAX_PARALLEL_TIMERS_PER_SESSION {
        return Err(format!(
            "max_parallel_timers must be {MAX_PARALLEL_TIMERS_PER_SESSION}"
        ));
    }
    if env.active_timers.len() > MAX_PARALLEL_TIMERS_PER_SESSION {
        return Err("active_timers exceeds 32-timer cap".to_string());
    }
    if env.station_wip_bound == 0 || env.station_wip_bound > MAX_STATION_WIP {
        return Err(format!(
            "station_wip_bound must be within 1..={MAX_STATION_WIP}"
        ));
    }
    for t in &env.active_timers {
        if !is_valid_wait_id(&t.timer_id)
            || t.duration_secs == 0
            || t.duration_secs > MAX_WAIT_TIMER_SECS
            || t.remaining_secs > MAX_WAIT_TIMER_SECS
        {
            return Err(format!("invalid timer '{}' in envelope", t.timer_id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_non_interrupting_sibling_while_timer_ticks() {
        let branches = vec![
            WaitBranch {
                branch_id: "fg-blocker".to_string(),
                state: BranchState::Ready,
                priority: 100,
                timer_remaining_secs: 0,
                interrupts_foreground: true,
            },
            WaitBranch {
                branch_id: "wait-timer".to_string(),
                state: BranchState::Waiting,
                priority: 50,
                timer_remaining_secs: 120,
                interrupts_foreground: false,
            },
            WaitBranch {
                branch_id: "bg-sibling".to_string(),
                state: BranchState::Ready,
                priority: 10,
                timer_remaining_secs: 0,
                interrupts_foreground: false,
            },
        ];
        let dec = select_next_sibling_branch(&branches).expect("valid");
        assert_eq!(dec.selected_branch_id.as_deref(), Some("bg-sibling"));
        assert_eq!(dec.ticking_waiting_branches, 1);
        assert_eq!(dec.skipped_interrupting_branches, 1);
    }

    #[test]
    fn rejects_timer_above_900s_cap() {
        let branches = vec![WaitBranch {
            branch_id: "too-long".to_string(),
            state: BranchState::Waiting,
            priority: 1,
            timer_remaining_secs: 901,
            interrupts_foreground: false,
        }];
        assert!(select_next_sibling_branch(&branches).is_err());
    }

    #[test]
    fn workflow_planner_supports_32_timers_littles_law_and_envelope() {
        let timers: Vec<WaitTimerSpec> = (0..32)
            .map(|i| WaitTimerSpec {
                timer_id: format!("t-{i:02}"),
                duration_secs: 300,
                remaining_secs: 180,
                wake_on: vec![],
                active: true,
            })
            .collect();
        let req = WorkflowPlanRequest {
            session_id: "sess-1".to_string(),
            timers,
            subtasks: vec![
                ParallelSubtask {
                    subtask_id: "blocked-by-t00".to_string(),
                    kind: SubtaskKind::DagRoute,
                    depends_on: vec![],
                    blocked_by_timers: vec!["t-00".to_string()],
                    priority: 99,
                    interrupts_foreground: false,
                    completed: false,
                },
                ParallelSubtask {
                    subtask_id: "fg-skip".to_string(),
                    kind: SubtaskKind::DagRoute,
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 90,
                    interrupts_foreground: true,
                    completed: false,
                },
                ParallelSubtask {
                    subtask_id: "p2p-merge-1".to_string(),
                    kind: SubtaskKind::P2pMapMerge,
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 50,
                    interrupts_foreground: false,
                    completed: false,
                },
                ParallelSubtask {
                    subtask_id: "dag-ready-2".to_string(),
                    kind: SubtaskKind::DagRoute,
                    depends_on: vec![],
                    blocked_by_timers: vec![],
                    priority: 40,
                    interrupts_foreground: false,
                    completed: false,
                },
            ],
            // lambda = 7200/3600000 = 0.002/ms; max W = 2000ms -> WIP = 4.
            arrival_rate_per_hour: 7_200.0,
            planner_service_ms: 1_000.0,
            writer_service_ms: 2_000.0,
            test_runner_service_ms: 1_500.0,
            station_concurrency: 2,
        };
        let plan = plan_parallel_wait_workflow(&req, 1_767_267_200_000).expect("plan ok");
        assert_eq!(plan.active_timer_count, 32);
        assert_eq!(plan.station_wip_bound, 4);
        assert!(!plan.stalls_llm_generation);
        assert_eq!(
            plan.ready_subtask_ids,
            vec!["p2p-merge-1".to_string(), "dag-ready-2".to_string()]
        );
        assert_eq!(
            plan.p2p_map_merge_ready_ids,
            vec!["p2p-merge-1".to_string()]
        );
        assert_eq!(plan.skipped_interrupting_ids, vec!["fg-skip".to_string()]);
        assert_eq!(plan.snapshot_envelope.schema, WAIT_STATE_SCHEMA_V1);
        assert!(validate_wait_state_envelope(&plan.snapshot_envelope).is_ok());

        let mut too_many = req;
        too_many.timers.push(WaitTimerSpec {
            timer_id: "t-32".to_string(),
            duration_secs: 60,
            remaining_secs: 60,
            wake_on: vec![],
            active: true,
        });
        assert!(plan_parallel_wait_workflow(&too_many, 0).is_err());
    }
}
