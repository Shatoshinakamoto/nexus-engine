// =============================================================================
// File: crates/nexus-runtime/src/wait_dag_mcp.rs
// Purpose: Native MCP tool schemas and session-isolated dispatcher for
//          non-interrupting parallel `WaitDAG` v2 (`WAIT-06..10`):
//            - `nexus_wait_dag_plan`: validate/store parallel timer + subtask DAG
//            - `nexus_wait_dag_step`: advance timers & select ready non-interrupting route
//            - `nexus_wait_dag_wake`: fire early `wake_on` event cancellation
// Security controls:
//   - CWE-639 / CWE-203: `session_id` is bound outside untrusted tool arguments.
//   - CWE-20 / CWE-400: `deny_unknown_fields`, `1..=900 s` cap, `<= 32` active
//     timers, `<= 128` subtasks, bounded event lists.
//   - CCR-1 / CCR-5: zero busy-wait polling; skips `interrupts_foreground: true`.
// Dependencies: `crate::wait_dag_live_executor`, `crate::wait_dag_scheduler`,
//               `serde`, `serde_json`.
// =============================================================================

//! Native MCP tool schemas and dispatcher for non-interrupting `WaitDAG` v2 (`WAIT-06..10`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::wait_dag_live_executor::{LiveDispatchOutcome, WaitDagLiveExecutor};
use crate::wait_dag_scheduler::{
    ParallelSubtask, WaitTimerSpec, MAX_PARALLEL_TIMERS_PER_SESSION, MAX_SUBTASKS_PER_PLAN,
    MAX_WAIT_TIMER_SECS,
};

const MAX_WAKE_EVENTS_PER_CALL: usize = 16;
/// Maximum number of concurrent session DAGs held in memory (`CWE-400`).
pub const MAX_WAIT_DAG_SESSIONS: usize = 64;

/// Bounded, LRU-evicting in-memory store mapping authenticated `session_id` -> `WaitDagLiveExecutor`.
#[derive(Debug, Default)]
pub struct WaitDagSessionStore {
    sessions: BTreeMap<String, WaitDagLiveExecutor>,
    lru: VecDeque<String>,
}

impl WaitDagSessionStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn touch_lru(&mut self, session_id: &str) {
        if let Some(pos) = self.lru.iter().position(|id| id == session_id) {
            self.lru.remove(pos);
        }
        self.lru.push_back(session_id.to_string());
    }

    fn ensure_session(&mut self, session_id: &str) -> Result<&mut WaitDagLiveExecutor, String> {
        if !self.sessions.contains_key(session_id) {
            let exec = WaitDagLiveExecutor::new(session_id)?;
            while self.sessions.len() >= MAX_WAIT_DAG_SESSIONS {
                if let Some(oldest) = self.lru.pop_front() {
                    self.sessions.remove(&oldest);
                } else {
                    break;
                }
            }
            self.sessions.insert(session_id.to_string(), exec);
        }
        self.touch_lru(session_id);
        self.sessions
            .get_mut(session_id)
            .ok_or_else(|| "wait_dag_session_missing".to_string())
    }

    pub fn seed(
        &mut self,
        session_id: &str,
        timers: Vec<WaitTimerSpec>,
        subtasks: Vec<ParallelSubtask>,
    ) -> Result<(), String> {
        if timers.len() > MAX_PARALLEL_TIMERS_PER_SESSION {
            return Err("parallel_timer_limit_exceeded_32".to_string());
        }
        if subtasks.len() > MAX_SUBTASKS_PER_PLAN {
            return Err("subtask_limit_exceeded_128".to_string());
        }
        let exec = self.ensure_session(session_id)?;
        for t in timers {
            exec.add_timer(t)?;
        }
        for s in subtasks {
            exec.add_subtask(s)?;
        }
        Ok(())
    }

    pub fn dispatch(
        &mut self,
        session_id: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Result<Value, String> {
        let exec = self.ensure_session(session_id)?;
        dispatch_wait_dag_mcp_tool(exec, tool_name, arguments)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    #[must_use]
    pub fn contains(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }
}

fn global_session_store() -> &'static Mutex<WaitDagSessionStore> {
    static STORE: OnceLock<Mutex<WaitDagSessionStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(WaitDagSessionStore::new()))
}

fn dispatch_with_mutex(
    store_lock: &Mutex<WaitDagSessionStore>,
    session_id: &str,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, String> {
    let mut store = store_lock
        .lock()
        .map_err(|_| "wait_dag_session_store_poisoned".to_string())?;
    store.dispatch(session_id, tool_name, arguments)
}

/// Seeds timers and/or subtasks into the persistent session-scoped `WaitDAG` store.
pub fn seed_wait_dag_session(
    session_id: &str,
    timers: Vec<WaitTimerSpec>,
    subtasks: Vec<ParallelSubtask>,
) -> Result<(), String> {
    let mut store = global_session_store()
        .lock()
        .map_err(|_| "wait_dag_session_store_poisoned".to_string())?;
    store.seed(session_id, timers, subtasks)
}

/// Dispatches a `nexus_wait_dag_*` MCP tool call against the persistent session-scoped store.
pub fn dispatch_wait_dag_mcp_tool_for_session(
    session_id: &str,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, String> {
    dispatch_with_mutex(global_session_store(), session_id, tool_name, arguments)
}

/// One MCP tool schema descriptor for `WaitDAG` v2.
#[derive(Debug, Clone, serde::Serialize)]
pub struct WaitDagMcpToolSchema {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Returns the 3 native MCP tool schemas for `WaitDAG` v2.
#[must_use]
pub fn wait_dag_mcp_tools() -> Vec<WaitDagMcpToolSchema> {
    vec![
        WaitDagMcpToolSchema {
            name: "nexus_wait_dag_plan",
            description: "Register parallel non-interrupting wait timers (1..=900 s, max 32 active) and dependent DAG/P2P subtasks (max 128) bound to the authenticated session.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["timers", "subtasks"],
                "properties": {
                    "timers": { "type": "array", "maxItems": MAX_PARALLEL_TIMERS_PER_SESSION },
                    "subtasks": { "type": "array", "maxItems": MAX_SUBTASKS_PER_PLAN }
                }
            }),
        },
        WaitDagMcpToolSchema {
            name: "nexus_wait_dag_step",
            description: "Advance active session timers by elapsed_secs, optionally fire wake_on events, and pick the next unblocked non-interrupting sibling route without stalling generation.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["elapsed_secs"],
                "properties": {
                    "elapsed_secs": { "type": "integer", "minimum": 0, "maximum": MAX_WAIT_TIMER_SECS },
                    "fired_events": { "type": "array", "maxItems": MAX_WAKE_EVENTS_PER_CALL, "items": { "type": "string" } }
                }
            }),
        },
        WaitDagMcpToolSchema {
            name: "nexus_wait_dag_wake",
            description: "Immediately cancel active timers subscribed to event_id and return newly unblocked non-interrupting sibling routes.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["event_id"],
                "properties": {
                    "event_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
        },
    ]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgs {
    timers: Vec<WaitTimerSpec>,
    subtasks: Vec<ParallelSubtask>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepArgs {
    elapsed_secs: u64,
    #[serde(default)]
    fired_events: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeArgs {
    event_id: String,
}

/// Dispatches one session-bound `nexus_wait_dag_*` MCP tool call against `exec`.
pub fn dispatch_wait_dag_mcp_tool(
    exec: &mut WaitDagLiveExecutor,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, String> {
    match tool_name {
        "nexus_wait_dag_plan" => {
            let args: PlanArgs =
                serde_json::from_value(arguments).map_err(|e| format!("invalid_plan_args: {e}"))?;
            if args.timers.len() > MAX_PARALLEL_TIMERS_PER_SESSION {
                return Err("parallel_timer_limit_exceeded_32".to_string());
            }
            if args.subtasks.len() > MAX_SUBTASKS_PER_PLAN {
                return Err("subtask_limit_exceeded_128".to_string());
            }
            for timer in args.timers {
                exec.add_timer(timer)?;
            }
            for subtask in args.subtasks {
                exec.add_subtask(subtask)?;
            }
            let outcome: LiveDispatchOutcome = exec.advance_and_dispatch(0, &[]);
            Ok(json!({ "ok": true, "tool": tool_name, "dispatch": outcome }))
        }
        "nexus_wait_dag_step" => {
            let args: StepArgs =
                serde_json::from_value(arguments).map_err(|e| format!("invalid_step_args: {e}"))?;
            if args.elapsed_secs > MAX_WAIT_TIMER_SECS {
                return Err("elapsed_exceeds_max_900s".to_string());
            }
            if args.fired_events.len() > MAX_WAKE_EVENTS_PER_CALL {
                return Err("too_many_wake_events".to_string());
            }
            let refs: Vec<&str> = args.fired_events.iter().map(String::as_str).collect();
            let outcome = exec.advance_and_dispatch(args.elapsed_secs, &refs);
            Ok(json!({ "ok": true, "tool": tool_name, "dispatch": outcome }))
        }
        "nexus_wait_dag_wake" => {
            let args: WakeArgs =
                serde_json::from_value(arguments).map_err(|e| format!("invalid_wake_args: {e}"))?;
            if args.event_id.is_empty() || args.event_id.len() > 128 {
                return Err("invalid_event_id".to_string());
            }
            let outcome = exec.advance_and_dispatch(0, &[args.event_id.as_str()]);
            Ok(json!({ "ok": true, "tool": tool_name, "dispatch": outcome }))
        }
        _ => Err("unknown_wait_dag_mcp_tool".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait_dag_scheduler::SubtaskKind;

    #[test]
    fn mcp_wait_dag_plan_step_wake_runs_non_interrupting_routes() {
        let mut exec = WaitDagLiveExecutor::new("sess-mcp-01").unwrap();
        let tools = wait_dag_mcp_tools();
        assert_eq!(tools.len(), 3);

        let plan_res = dispatch_wait_dag_mcp_tool(
            &mut exec,
            "nexus_wait_dag_plan",
            json!({
                "timers": [
                    {
                        "timer_id": "t-build",
                        "duration_secs": 300,
                        "remaining_secs": 300,
                        "wake_on": ["build_done"],
                        "active": true
                    }
                ],
                "subtasks": [
                    {
                        "subtask_id": "sub-merge",
                        "kind": SubtaskKind::P2pMapMerge,
                        "depends_on": [],
                        "blocked_by_timers": ["t-build"],
                        "priority": 100,
                        "interrupts_foreground": false,
                        "completed": false
                    },
                    {
                        "subtask_id": "sub-noisy",
                        "kind": SubtaskKind::DagRoute,
                        "depends_on": [],
                        "blocked_by_timers": [],
                        "priority": 90,
                        "interrupts_foreground": true,
                        "completed": false
                    },
                    {
                        "subtask_id": "sub-docs",
                        "kind": SubtaskKind::DagRoute,
                        "depends_on": [],
                        "blocked_by_timers": [],
                        "priority": 40,
                        "interrupts_foreground": false,
                        "completed": false
                    }
                ]
            }),
        )
        .unwrap();
        assert_eq!(plan_res["dispatch"]["selected_subtask_id"], "sub-docs");
        assert_eq!(plan_res["dispatch"]["skipped_interrupting"], 1);
        assert_eq!(plan_res["dispatch"]["stalls_llm_generation"], false);

        let step_res = dispatch_wait_dag_mcp_tool(
            &mut exec,
            "nexus_wait_dag_step",
            json!({ "elapsed_secs": 60 }),
        )
        .unwrap();
        assert_eq!(step_res["dispatch"]["selected_subtask_id"], "sub-docs");

        let wake_res = dispatch_wait_dag_mcp_tool(
            &mut exec,
            "nexus_wait_dag_wake",
            json!({ "event_id": "build_done" }),
        )
        .unwrap();
        assert_eq!(wake_res["dispatch"]["selected_subtask_id"], "sub-merge");
        assert_eq!(wake_res["dispatch"]["woken_timer_ids"], json!(["t-build"]));

        // Reject unknown tool and over-cap elapsed seconds.
        assert!(dispatch_wait_dag_mcp_tool(&mut exec, "bad_tool", json!({})).is_err());
        assert!(dispatch_wait_dag_mcp_tool(
            &mut exec,
            "nexus_wait_dag_step",
            json!({ "elapsed_secs": 901 }),
        )
        .is_err());
    }

    #[test]
    fn session_store_persists_isolates_evicts_lru_and_handles_poison() {
        let store_lock = Mutex::new(WaitDagSessionStore::new());
        let plan_args = json!({
            "timers": [{
                "timer_id": "t-a",
                "duration_secs": 120,
                "remaining_secs": 120,
                "wake_on": ["evt_a"],
                "active": true
            }],
            "subtasks": [{
                "subtask_id": "sub-a",
                "kind": SubtaskKind::DagRoute,
                "depends_on": [],
                "blocked_by_timers": ["t-a"],
                "priority": 10,
                "interrupts_foreground": false,
                "completed": false
            }]
        });
        dispatch_with_mutex(&store_lock, "sess-a", "nexus_wait_dag_plan", plan_args).unwrap();
        // Persistence across separate calls: step sees timer planned earlier.
        let step_a = dispatch_with_mutex(
            &store_lock,
            "sess-a",
            "nexus_wait_dag_step",
            json!({ "elapsed_secs": 20 }),
        )
        .unwrap();
        assert_eq!(step_a["dispatch"]["active_timer_ids"], json!(["t-a"]));
        // Session isolation: sess-b cannot see or wake sess-a's timer.
        let step_b = dispatch_with_mutex(
            &store_lock,
            "sess-b",
            "nexus_wait_dag_wake",
            json!({ "event_id": "evt_a" }),
        )
        .unwrap();
        assert_eq!(step_b["dispatch"]["woken_timer_ids"], json!([]));
        let still_active = dispatch_with_mutex(
            &store_lock,
            "sess-a",
            "nexus_wait_dag_step",
            json!({ "elapsed_secs": 0 }),
        )
        .unwrap();
        assert_eq!(still_active["dispatch"]["active_timer_ids"], json!(["t-a"]));

        // LRU eviction: filling 65 sessions evicts oldest (`sess-b` since `sess-a` was touched last).
        {
            let mut store = store_lock.lock().unwrap();
            for i in 0..63 {
                store
                    .dispatch(
                        &format!("sess-fill-{i:02}"),
                        "nexus_wait_dag_step",
                        json!({ "elapsed_secs": 0 }),
                    )
                    .unwrap();
            }
            assert_eq!(store.len(), MAX_WAIT_DAG_SESSIONS);
            assert!(!store.contains("sess-b"));
            assert!(store.contains("sess-a"));
        }

        // Poisoned mutex returns Err cleanly instead of panicking.
        let poisoned = Mutex::new(WaitDagSessionStore::new());
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = poisoned.lock().unwrap();
            panic!("simulate panic");
        }));
        assert_eq!(
            dispatch_with_mutex(
                &poisoned,
                "sess-p",
                "nexus_wait_dag_step",
                json!({ "elapsed_secs": 0 }),
            ),
            Err("wait_dag_session_store_poisoned".to_string())
        );
    }
}
