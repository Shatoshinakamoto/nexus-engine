// =============================================================================
// File: crates/nexus-proxy/src/failure_memory.rs
// Purpose: Failure Memory loop prevention mechanism (Track 1 - Feature F-13).
// Inputs/Outputs: Blocks repeated broken tool calls with identical arguments
//                 while allowing recovery when arguments change. Records
//                 `Error` nodes into SQLite `task_nodes`.
//                 LRN-3 (docs/roadmap/DB-SELF-LEARNING-PLAN.md): when the operator sets
//                 NEXUS_PROXY_LESSONS_DB to a catdb file, every failure is also recorded in
//                 that file's experience memory (nexus_catdb::lessons), a blocked call carries
//                 the lesson's known fix as reference text, and a later success of the same tool
//                 in the same session verifies a lesson that has a recorded fix (which
//                 summarizes it and clears its stored raw errors).
// Security Controls:
//   - CWE-400 (Uncontrolled Resource Consumption): Prevents runaway infinite
//     loop model retries against broken MCP tools.
//   - Lessons: opt-in (env unset = off); error text is scrubbed of secrets by
//     nexus_catdb before storage (CWE-532); fixes are reference text shown to the
//     model, never executed (OWASP LLM06); a lessons error never changes the
//     tool result (the lesson store is advisory).
//   - NIST SP 800-53 SI-11 (Error Handling)
//   - NIST SP 800-53 AU-10 (Audit Non-Repudiation)
// =============================================================================

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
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
    /// Experience-memory lesson for this failure (LRN-3), when lessons are on.
    pub lesson_signature: Option<String>,
    /// What fixed this kind of failure before (reference text, never executed).
    pub known_fix: Option<String>,
    /// Trust in `known_fix` (0..1).
    pub fix_confidence: f64,
}

/// Environment variable naming the catdb file used as the proxy's experience memory (LRN-3).
pub const ENV_LESSONS_DB: &str = "NEXUS_PROXY_LESSONS_DB";

/// In-memory tracker for repeated tool execution failures.
pub struct FailureMemory {
    records: RwLock<HashMap<(String, String, String), FailureRecord>>,
    next_seq: AtomicU64,
    lessons: Option<Mutex<nexus_catdb::CatDb>>,
}

impl FailureMemory {
    /// Creates a new, empty [`FailureMemory`].
    pub fn new() -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
            lessons: None,
        }
    }

    /// Failure Memory that also learns into the catdb file at `path` (LRN-3).
    ///
    /// Errors: the catdb error code (`not_a_file` for links, `not_catdb`, `io`, `store`).
    pub fn with_lessons_db(path: &std::path::Path) -> Result<Self, String> {
        let db = nexus_catdb::CatDb::open(path).map_err(|e| e.0.to_string())?;
        Ok(Self {
            lessons: Some(Mutex::new(db)),
            ..Self::new()
        })
    }

    /// Plain Failure Memory, or one with lessons when `NEXUS_PROXY_LESSONS_DB` is set.
    ///
    /// Errors: a set but unusable path stops the start (fail closed, CWE-20) instead of silently running without.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(ENV_LESSONS_DB) {
            Ok(p) if !p.trim().is_empty() => Self::with_lessons_db(std::path::Path::new(p.trim()))
                .map_err(|e| format!("{ENV_LESSONS_DB}: {e}")),
            _ => Ok(Self::new()),
        }
    }

    /// Whether failures are also learned as lessons.
    pub fn lessons_enabled(&self) -> bool {
        self.lessons.is_some()
    }

    /// Text returned for a call blocked by Failure Memory, with the known fix when a lesson has one.
    pub fn blocked_message(&self, session_id: &str, tool_name: &str, args_hash: &str) -> String {
        let base = "Blocked by failure memory: repeated broken call detected";
        // LRN-PC-4 follow-up: the fix was cached when the failure was recorded, so a fix written after the
        // session's first failure (by a person, another session or an agent) was not shown until a new session.
        // Re-read the lesson now; on any lessons error keep the cached record (the store is advisory).
        let mut rec = self.get_failure(session_id, tool_name, args_hash);
        if let (Some(r), Some(lessons)) = (rec.as_mut(), self.lessons.as_ref()) {
            if let Some(sig) = r.lesson_signature.clone() {
                let fresh = lessons
                    .lock()
                    .ok()
                    .and_then(|db| db.lesson_lookup_signature(&sig).ok().flatten());
                if let Some(l) = fresh {
                    if l.fix.is_some() {
                        r.known_fix = l.fix.clone();
                        r.fix_confidence = l.confidence;
                        // Keep the cache in step so later reads agree with what the model was told.
                        if let Ok(mut map) = self.records.write() {
                            if let Some(e) = map.get_mut(&(
                                session_id.to_string(),
                                tool_name.to_string(),
                                args_hash.to_string(),
                            )) {
                                e.known_fix = l.fix;
                                e.fix_confidence = l.confidence;
                            }
                        }
                    }
                }
            }
        }
        match rec {
            Some(FailureRecord {
                known_fix: Some(fix),
                fix_confidence,
                failure_count,
                ..
            }) => {
                // SECURITY: labelled as reference data; the model decides, nothing runs (OWASP LLM01/LLM06).
                let fix: String = fix.chars().take(1000).collect();
                format!(
                    "{base} ({failure_count} failure(s)). Known fix from earlier failures \
                     (reference only, confidence {fix_confidence:.2}): {fix}"
                )
            }
            _ => base.to_string(),
        }
    }

    /// A tool call succeeded: lessons with a recorded fix that this session hit for this tool are verified
    /// (summarized, raw errors cleared). Returns how many were verified.
    pub fn record_success(&self, session_id: &str, tool_name: &str) -> usize {
        let Some(lessons) = &self.lessons else {
            return 0;
        };
        let sigs: Vec<String> = match self.records.read() {
            Ok(map) => map
                .values()
                .filter(|r| r.session_id == session_id && r.tool_name == tool_name)
                .filter_map(|r| r.lesson_signature.clone())
                .collect(),
            Err(_) => return 0,
        };
        if sigs.is_empty() {
            return 0;
        }
        let Ok(mut db) = lessons.lock() else {
            return 0;
        };
        let now = now_secs();
        let mut n = 0;
        for sig in sigs {
            // Only a lesson with a fix that is not yet proven counts as "the fix worked".
            let learned = db
                .lesson_get(&sig)
                .ok()
                .flatten()
                .is_some_and(|l| l.status == "learned");
            if learned && db.lesson_verify(&sig, now).is_ok() {
                n += 1;
            }
        }
        n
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
        // LRN-3: learn the failure first (outside the records lock). Errors here never change the result.
        let lesson = self.lessons.as_ref().and_then(|m| {
            let mut db = m.lock().ok()?;
            let tool = sanitize_tool(tool_name);
            db.lesson_record_failure(
                &tool,
                error_message,
                "proxy tool call",
                now_ms / 1000,
                &nexus_catdb::lessons::LessonLimits::default(),
            )
            .ok()
        });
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
                lesson_signature: None,
                known_fix: None,
                fix_confidence: 0.0,
            });
            if let Some(l) = &lesson {
                entry.lesson_signature = Some(l.signature.clone());
                entry.known_fix = l.known_fix.clone();
                entry.fix_confidence = l.confidence;
            }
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

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Maps a tool name onto the lesson label allow-list `[A-Za-z0-9_.:/-]{1,64}` (CWE-20).
fn sanitize_tool(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if s.is_empty() {
        "tool".into()
    } else {
        s
    }
}

impl Default for FailureMemory {
    fn default() -> Self {
        Self::new()
    }
}

/// LRN-10: A cluster of near-duplicate failure records grouped by normalized error signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorCluster {
    pub signature: String,
    pub tool_name: String,
    pub total_failures: usize,
    pub member_count: usize,
}

/// Normalizes an error string by stripping hex addresses, UUID-like tokens, and numbers
/// so near-duplicate errors from different runs/lines cluster together (LRN-10).
pub fn normalize_error_signature(err: &str) -> Vec<String> {
    let mut tokens: Vec<String> = err
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| {
            let low = t.to_ascii_lowercase();
            if low.starts_with("0x") || low.bytes().all(|b| b.is_ascii_digit()) {
                "<num>".to_string()
            } else {
                low
            }
        })
        .collect();
    tokens.sort();
    tokens.dedup();
    tokens
}

fn jaccard_similarity(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let (mut i, mut j, mut inter) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        1.0
    } else {
        inter as f64 / union as f64
    }
}

/// LRN-10: Groups near-duplicate failure records of the same tool using normalized Jaccard >= 0.75.
/// Library with a unit test; no route or program calls it yet. The lesson memory (nexus-catdb) dropped this kind of
/// matching after it was wrong too often on real error logs, so measure it before connecting it.
pub fn cluster_near_duplicate_errors(records: &[FailureRecord]) -> Vec<ErrorCluster> {
    let mut clusters: Vec<(Vec<String>, ErrorCluster)> = Vec::new();
    for rec in records {
        let sig_tokens = normalize_error_signature(&rec.last_error);
        let found = clusters.iter_mut().find(|(toks, c)| {
            c.tool_name == rec.tool_name && jaccard_similarity(toks, &sig_tokens) >= 0.75
        });
        if let Some((_, c)) = found {
            c.total_failures += rec.failure_count;
            c.member_count += 1;
        } else {
            clusters.push((
                sig_tokens.clone(),
                ErrorCluster {
                    signature: sig_tokens.join(" "),
                    tool_name: rec.tool_name.clone(),
                    total_failures: rec.failure_count,
                    member_count: 1,
                },
            ));
        }
    }
    clusters.into_iter().map(|(_, c)| c).collect()
}

#[cfg(test)]
mod lrn10_tests {
    use super::*;

    #[test]
    fn lrn10_clusters_near_duplicate_errors_ignoring_line_and_hex_noise() {
        let make = |err: &str, count: usize| FailureRecord {
            session_id: "s1".into(),
            tool_name: "read_file".into(),
            args_hash: "h".into(),
            failure_count: count,
            last_error: err.into(),
            failed_at_ms: 0,
            lesson_signature: None,
            known_fix: None,
            fix_confidence: 0.0,
        };
        let recs = vec![
            make("permission denied at line 42 addr 0xdeadbeef", 2),
            make("permission denied at line 99 addr 0x1234abcd", 3),
            make("timeout waiting for upstream socket", 1),
        ];
        let clusters = cluster_near_duplicate_errors(&recs);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].member_count, 2);
        assert_eq!(clusters[0].total_failures, 5);
        assert_eq!(clusters[1].member_count, 1);
    }
}
