// =============================================================================
// File: crates/nexus-proxy/src/failure_memory.rs
// Purpose: Failure Memory loop prevention mechanism (Track 1 - Feature F-13).
// Inputs/Outputs: Blocks repeated broken tool calls with identical arguments
//                 while allowing recovery when arguments change. Records
//                 `Error` nodes into SQLite `task_nodes`.
// Security Controls:
//   - CWE-400 (Uncontrolled Resource Consumption): Prevents runaway infinite
//     loop model retries against broken MCP tools.
//   - NIST SP 800-53 SI-11 (Error Handling)
//   - NIST SP 800-53 AU-10 (Audit Non-Repudiation)
// =============================================================================

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_store::{NexusStore, TaskNode};

const MAX_FAILURE_RECORDS: usize = 4096;

/// Represents a failure event recorded by [`FailureMemory`].
#[derive(Debug, Clone)]
pub struct FailureRecord {
    pub session_id: String,
    pub tool_name: String,
    pub args_hash: String,
    pub failure_count: usize,
    pub last_error: String,
    pub failed_at_ms: i64,
}

/// In-memory tracker for repeated tool execution failures.
pub struct FailureMemory {
    records: RwLock<HashMap<(String, String, String), FailureRecord>>,
    next_seq: AtomicU64,
}

impl FailureMemory {
    /// Creates a new, empty [`FailureMemory`].
    pub fn new() -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Checks whether an exact tool call `(session_id, tool_name, args_hash)` is
    /// currently blocked by Failure Memory.
    pub fn is_blocked(&self, session_id: &str, tool_name: &str, args_hash: &str) -> bool {
        let key = (
            session_id.to_string(),
            tool_name.to_string(),
            args_hash.to_string(),
        );
        if let Ok(map) = self.records.read() {
            map.contains_key(&key)
        } else {
            false
        }
    }

    /// Gets the failure details if blocked.
    pub fn get_failure(
        &self,
        session_id: &str,
        tool_name: &str,
        args_hash: &str,
    ) -> Option<FailureRecord> {
        let key = (
            session_id.to_string(),
            tool_name.to_string(),
            args_hash.to_string(),
        );
        let map = self.records.read().ok()?;
        map.get(&key).cloned()
    }

    #[allow(clippy::unnecessary_sort_by)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Lists recorded failure blocks, optionally filtered by `session_id`.
    pub fn list_failures(&self, session_id: Option<&str>) -> Vec<FailureRecord> {
        let Ok(map) = self.records.read() else {
            return Vec::new();
        };
        let mut rows: Vec<FailureRecord> = map
            .values()
            .filter(|rec| session_id.is_none_or(|sid| rec.session_id == sid))
            .cloned()
            .collect();
        rows.sort_by(|a, b| b.failed_at_ms.cmp(&a.failed_at_ms));
        rows
    }

    /// Clears recorded failure blocks (all or scoped by `session_id`), returning removed count.
    pub fn clear_failures(&self, session_id: Option<&str>) -> usize {
        let Ok(mut map) = self.records.write() else {
            return 0;
        };
        if let Some(sid) = session_id {
            let before = map.len();
            map.retain(|k, _| k.0 != sid);
            before.saturating_sub(map.len())
        } else {
            let count = map.len();
            map.clear();
            count
        }
    }

    /// Records a failure event in Failure Memory and persists an `Error` node
    /// into SQLite `task_nodes` via [`NexusStore`].
    pub fn record_failure(
        &self,
        session_id: &str,
        tool_name: &str,
        args_hash: &str,
        error_message: &str,
        store: &NexusStore,
    ) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        let key = (
            session_id.to_string(),
            tool_name.to_string(),
            args_hash.to_string(),
        );
        if let Ok(mut map) = self.records.write() {
            if !map.contains_key(&key) && map.len() >= MAX_FAILURE_RECORDS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, rec)| rec.failed_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
            let entry = map.entry(key).or_insert_with(|| FailureRecord {
                session_id: session_id.to_string(),
                tool_name: tool_name.to_string(),
                args_hash: args_hash.to_string(),
                failure_count: 0,
                last_error: error_message.to_string(),
                failed_at_ms: now_ms,
            });
            entry.failure_count += 1;
            entry.last_error = error_message.to_string();
            entry.failed_at_ms = now_ms;
        }
        // SECURITY: the live event names the session and tool only; the error text stays out (CWE-209, CWE-532).
        crate::events::failure_recorded(session_id, tool_name);

        // Persist an Error node in the session's Task State Graph (F-13 / F-14)
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let error_node_id = format!("err-{}-{}-{}", session_id, now_ms, seq);
        let error_node = TaskNode {
            id: error_node_id,
            session_id: session_id.to_string(),
            node_type: "Error".to_string(),
            status: "failed".to_string(),
            summary: format!("Tool call '{tool_name}' failed: {error_message}"),
            provenance_id: None,
        };

        let _ = store.upsert_task_node(&error_node);
    }
}

impl Default for FailureMemory {
    fn default() -> Self {
        Self::new()
    }
}
