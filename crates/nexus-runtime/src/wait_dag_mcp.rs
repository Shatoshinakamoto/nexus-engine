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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::wait_dag_live_executor::{
    LiveDispatchOutcome, WaitDagExecutorDiskV1, WaitDagLiveExecutor,
};
use crate::wait_dag_scheduler::{
    ParallelSubtask, WaitTimerSpec, MAX_PARALLEL_TIMERS_PER_SESSION, MAX_SUBTASKS_PER_PLAN,
    MAX_WAIT_TIMER_SECS,
};

const MAX_WAKE_EVENTS_PER_CALL: usize = 16;
/// Maximum number of concurrent session DAGs held in memory (`CWE-400`).
pub const MAX_WAIT_DAG_SESSIONS: usize = 64;
/// Persisted session-store schema identifier (`NXH-W7-03`).
pub const WAIT_DAG_SESSIONS_SCHEMA_V1: &str = "nexus.wait-dag-sessions.v1";
/// Maximum byte cap for persisted session checkpoints (`CWE-400`).
pub const MAX_WAIT_DAG_PERSIST_BYTES: usize = 1_048_576;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitDagSessionsDiskV1 {
    schema: String,
    sessions: Vec<WaitDagExecutorDiskV1>,
}

fn validate_persist_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("persist_path_must_be_absolute".to_string());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("persist_path_traversal_refused".to_string());
    }
    let Some(parent) = path.parent() else {
        return Err("persist_path_missing_parent".to_string());
    };
    if parent.as_os_str().is_empty() {
        return Err("persist_path_missing_parent".to_string());
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("persist_path_invalid_filename".to_string());
    };
    if name.is_empty() {
        return Err("persist_path_invalid_filename".to_string());
    }
    Ok(())
}

fn ensure_not_symlink_file(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!("{label}_not_regular_file"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("{label}_stat_failed: {err}")),
    }
}

fn ensure_not_symlink_dir(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("{label}_not_regular_dir"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("{label}_stat_failed: {err}")),
    }
}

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

    /// Atomically persists the session store as bounded JSON (`NXH-W7-03`, `CWE-22`, `CWE-59`, `CWE-400`).
    pub fn save_to_file(&self, path: &Path) -> Result<(), String> {
        validate_persist_path(path)?;
        if self.sessions.len() > MAX_WAIT_DAG_SESSIONS {
            return Err("session_limit_exceeded_64".to_string());
        }
        let parent = path
            .parent()
            .ok_or_else(|| "persist_path_missing_parent".to_string())?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "persist_path_invalid_filename".to_string())?;

        // Refuse symlink parent or symlink target before creating/writing anything (CWE-59).
        ensure_not_symlink_dir(parent, "persist_parent")?;
        ensure_not_symlink_file(path, "persist_target")?;

        let mut sessions = Vec::with_capacity(self.sessions.len());
        let mut included = BTreeSet::new();
        for sid in &self.lru {
            if let Some(exec) = self.sessions.get(sid) {
                if included.insert(sid.as_str()) {
                    sessions.push(exec.to_disk_entry());
                }
            }
        }
        for (sid, exec) in &self.sessions {
            if included.insert(sid.as_str()) {
                sessions.push(exec.to_disk_entry());
            }
        }

        let disk = WaitDagSessionsDiskV1 {
            schema: WAIT_DAG_SESSIONS_SCHEMA_V1.to_string(),
            sessions,
        };
        let encoded =
            serde_json::to_vec_pretty(&disk).map_err(|e| format!("persist_encode_failed: {e}"))?;
        if encoded.len() > MAX_WAIT_DAG_PERSIST_BYTES {
            return Err("persist_payload_exceeds_1mib".to_string());
        }

        if !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| format!("persist_mkdir_failed: {e}"))?;
        }
        ensure_not_symlink_dir(parent, "persist_parent")?;
        ensure_not_symlink_file(path, "persist_target")?;

        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{fname}.tmp.{}.{}", std::process::id(), seq));
        let write_res = (|| -> Result<(), String> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp_path)
                .map_err(|e| format!("persist_create_tmp_failed: {e}"))?;
            file.write_all(&encoded)
                .map_err(|e| format!("persist_write_tmp_failed: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("persist_sync_tmp_failed: {e}"))?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        // Pre-rename symlink recheck on target to narrow TOCTOU window (CWE-59).
        if let Err(err) = ensure_not_symlink_file(path, "persist_target") {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("persist_rename_failed: {err}"));
        }
        Ok(())
    }

    /// Loads a persisted session store with strict path, symlink, size, schema, and cap checks (`CWE-22`, `CWE-59`, `CWE-400`).
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        validate_persist_path(path)?;
        let parent = path
            .parent()
            .ok_or_else(|| "persist_path_missing_parent".to_string())?;
        ensure_not_symlink_dir(parent, "persist_parent")?;

        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("persist_source_stat_failed: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("persist_source_not_regular_file".to_string());
        }
        if meta.len() > MAX_WAIT_DAG_PERSIST_BYTES as u64 {
            return Err("persist_payload_exceeds_1mib".to_string());
        }

        let file =
            std::fs::File::open(path).map_err(|e| format!("persist_source_open_failed: {e}"))?;
        let mut buf = Vec::new();
        file.take((MAX_WAIT_DAG_PERSIST_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("persist_read_failed: {e}"))?;
        if buf.len() > MAX_WAIT_DAG_PERSIST_BYTES {
            return Err("persist_payload_exceeds_1mib".to_string());
        }

        let disk: WaitDagSessionsDiskV1 =
            serde_json::from_slice(&buf).map_err(|e| format!("persist_decode_failed: {e}"))?;
        if disk.schema != WAIT_DAG_SESSIONS_SCHEMA_V1 {
            return Err("persist_unsupported_schema".to_string());
        }
        if disk.sessions.len() > MAX_WAIT_DAG_SESSIONS {
            return Err("session_limit_exceeded_64".to_string());
        }

        let mut store = Self::new();
        let mut seen = BTreeSet::new();
        for entry in disk.sessions {
            if !seen.insert(entry.session_id.clone()) {
                return Err("persist_duplicate_session_id".to_string());
            }
            let sid = entry.session_id.clone();
            let exec = WaitDagLiveExecutor::from_disk_entry(entry)?;
            store.sessions.insert(sid.clone(), exec);
            store.lru.push_back(sid);
        }
        Ok(store)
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

fn dispatch_persisted_with_mutex(
    store_lock: &Mutex<WaitDagSessionStore>,
    session_id: &str,
    tool_name: &str,
    arguments: Value,
    checkpoint_path: Option<&Path>,
) -> Result<Value, String> {
    let mut store = store_lock
        .lock()
        .map_err(|_| "wait_dag_session_store_poisoned".to_string())?;
    if store.is_empty() {
        if let Some(path) = checkpoint_path {
            if validate_persist_path(path).is_ok() {
                if let Ok(meta) = std::fs::symlink_metadata(path) {
                    if !meta.file_type().is_symlink() && meta.is_file() {
                        if let Ok(loaded) = WaitDagSessionStore::load_from_file(path) {
                            *store = loaded;
                        }
                    }
                }
            }
        }
    }
    let mut val = store.dispatch(session_id, tool_name, arguments)?;
    if let Some(path) = checkpoint_path {
        if let Err(warn) = store.save_to_file(path) {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("persist_warning".to_string(), json!(warn));
            }
        }
    }
    Ok(val)
}

/// Dispatches a `nexus_wait_dag_*` MCP tool call against the persistent session-scoped store.
pub fn dispatch_wait_dag_mcp_tool_for_session(
    session_id: &str,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, String> {
    dispatch_with_mutex(global_session_store(), session_id, tool_name, arguments)
}

/// Dispatches a `nexus_wait_dag_*` MCP tool call with lazy disk reload and atomic checkpoint flush (`NXH-W7-03`).
pub fn dispatch_wait_dag_mcp_tool_for_session_persisted(
    session_id: &str,
    tool_name: &str,
    arguments: Value,
    checkpoint_path: Option<&Path>,
) -> Result<Value, String> {
    dispatch_persisted_with_mutex(
        global_session_store(),
        session_id,
        tool_name,
        arguments,
        checkpoint_path,
    )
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

    #[test]
    fn persisted_session_store_survives_restart_and_enforces_bounds_and_path_checks() {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nexus_wait_dag_persist_{}_{}",
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let checkpoint = dir.join("wait-dag-sessions.json");

        // 1. Plan -> atomic flush -> fresh load_from_file -> step & wake preserve state.
        let lock1 = Mutex::new(WaitDagSessionStore::new());
        dispatch_persisted_with_mutex(
            &lock1,
            "sess-restart",
            "nexus_wait_dag_plan",
            json!({
                "timers": [{
                    "timer_id": "t-ci",
                    "duration_secs": 300,
                    "remaining_secs": 300,
                    "wake_on": ["ci_done"],
                    "active": true
                }],
                "subtasks": [
                    {
                        "subtask_id": "sub-merge",
                        "kind": SubtaskKind::P2pMapMerge,
                        "depends_on": [],
                        "blocked_by_timers": ["t-ci"],
                        "priority": 100,
                        "interrupts_foreground": false,
                        "completed": false
                    },
                    {
                        "subtask_id": "sub-ready",
                        "kind": SubtaskKind::DagRoute,
                        "depends_on": [],
                        "blocked_by_timers": [],
                        "priority": 10,
                        "interrupts_foreground": false,
                        "completed": false
                    }
                ]
            }),
            Some(&checkpoint),
        )
        .unwrap();

        let reloaded = WaitDagSessionStore::load_from_file(&checkpoint).unwrap();
        assert!(reloaded.contains("sess-restart"));
        let lock2 = Mutex::new(WaitDagSessionStore::new());
        let step = dispatch_persisted_with_mutex(
            &lock2,
            "sess-restart",
            "nexus_wait_dag_step",
            json!({ "elapsed_secs": 30 }),
            Some(&checkpoint),
        )
        .unwrap();
        assert_eq!(step["dispatch"]["active_timer_ids"], json!(["t-ci"]));
        assert_eq!(step["dispatch"]["selected_subtask_id"], "sub-ready");

        let lock3 = Mutex::new(WaitDagSessionStore::new());
        let wake = dispatch_persisted_with_mutex(
            &lock3,
            "sess-restart",
            "nexus_wait_dag_wake",
            json!({ "event_id": "ci_done" }),
            Some(&checkpoint),
        )
        .unwrap();
        assert_eq!(wake["dispatch"]["woken_timer_ids"], json!(["t-ci"]));
        assert_eq!(wake["dispatch"]["selected_subtask_id"], "sub-merge");

        // 2. Relative and `..` traversal paths are refused (CWE-22).
        let store = WaitDagSessionStore::new();
        assert_eq!(
            store.save_to_file(Path::new("wait-dag-sessions.json")),
            Err("persist_path_must_be_absolute".to_string())
        );
        let traversal = dir.join("..").join("escape.json");
        assert_eq!(
            store.save_to_file(&traversal),
            Err("persist_path_traversal_refused".to_string())
        );
        assert_eq!(
            WaitDagSessionStore::load_from_file(&traversal).unwrap_err(),
            "persist_path_traversal_refused"
        );

        // 3. Oversized (> 1 MiB) checkpoint is rejected (CWE-400).
        let big = dir.join("oversized.json");
        std::fs::write(&big, vec![b' '; MAX_WAIT_DAG_PERSIST_BYTES + 1]).unwrap();
        assert_eq!(
            WaitDagSessionStore::load_from_file(&big).unwrap_err(),
            "persist_payload_exceeds_1mib"
        );

        // 4. Duplicate session_id and unsupported schema are rejected.
        let bad_schema = dir.join("bad-schema.json");
        std::fs::write(
            &bad_schema,
            serde_json::to_vec(&json!({ "schema": "nexus.wait-dag-sessions.v99", "sessions": [] }))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            WaitDagSessionStore::load_from_file(&bad_schema).unwrap_err(),
            "persist_unsupported_schema"
        );

        let dup_sessions = dir.join("dup.json");
        std::fs::write(
            &dup_sessions,
            serde_json::to_vec(&json!({
                "schema": WAIT_DAG_SESSIONS_SCHEMA_V1,
                "sessions": [
                    { "session_id": "dup", "timers": [], "subtasks": [] },
                    { "session_id": "dup", "timers": [], "subtasks": [] }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            WaitDagSessionStore::load_from_file(&dup_sessions).unwrap_err(),
            "persist_duplicate_session_id"
        );

        // 5. Symlink target is refused (CWE-59); skip only on unprivileged Windows (error 1314).
        let real_target = dir.join("real.json");
        std::fs::write(
            &real_target,
            serde_json::to_vec(&json!({ "schema": WAIT_DAG_SESSIONS_SCHEMA_V1, "sessions": [] }))
                .unwrap(),
        )
        .unwrap();
        let sym_path = dir.join("link.json");
        #[cfg(unix)]
        let sym_res = std::os::unix::fs::symlink(&real_target, &sym_path);
        #[cfg(windows)]
        let sym_res = std::os::windows::fs::symlink_file(&real_target, &sym_path);
        match sym_res {
            Ok(()) => {
                assert_eq!(
                    store.save_to_file(&sym_path),
                    Err("persist_target_not_regular_file".to_string())
                );
                assert_eq!(
                    WaitDagSessionStore::load_from_file(&sym_path).unwrap_err(),
                    "persist_source_not_regular_file"
                );
            }
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(1314) => {}
            Err(e) => panic!("unexpected symlink error: {e}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
