// =============================================================================
// File: crates/nexus-runtime/src/wait_board.rs
// Purpose: Non-interrupting parallel wait timers (`U40`, `WAIT-01..03`) so
//          models and orchestrators can park up to 16 bounded waits (`1..=900 s`)
//          while continuing independent ready tasks and waking reactively.
// Inputs / trust boundaries: Caller-provided session IDs, labels, durations, and
//          event IDs are UNTRUSTED input validated before state mutation.
// Security controls:
//   - CWE-400 (resource exhaustion): hard ceiling `MAX_WAIT_SECS` (`900 s`),
//     `MIN_WAIT_SECS` (`1 s`), `MAX_ACTIVE_PER_SESSION` (`16`), total wait
//     budget (`DEFAULT_BUDGET_SECS` = `7_200 s`), `MAX_EVENTS_PER_TIMER` (`8`).
//   - CWE-639 / CWE-203 (session isolation): cross-session lookups/cancels
//     return `Err(WaitError::NotFound)` without leaking timer existence.
//   - CWE-20 / CWE-117: ASCII identifier checks and control-char label filter.
//   - CWE-22 / CWE-59 / CWE-400 (WAIT-05 persistence): atomic temp+rename,
//     rejects symlink targets, caps persisted JSON to `MAX_PERSIST_BYTES`.
//   - CCR-1 / CCR-5: zero busy-wait polling; uses `tokio::sync::Notify` wakeups.
//   - NIST SP 800-53 SC-5 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `std`, `serde`, `serde_json`, `thiserror`, `tokio` (workspace pins only).
// =============================================================================

//! Bounded non-interrupting parallel wait board (`U40`, `WAIT-01..03`, `WAIT-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;

/// Minimum allowed wait timer increment in seconds.
pub const MIN_WAIT_SECS: u64 = 1;
/// Hard 15-minute ceiling per individual wait timer in seconds (`CWE-400`).
pub const MAX_WAIT_SECS: u64 = 900;
/// Default cumulative wait budget per session in seconds (`2 h`).
pub const DEFAULT_BUDGET_SECS: u64 = 7_200;
/// Maximum concurrent active wait timers per session (`CWE-400`).
pub const MAX_ACTIVE_PER_SESSION: usize = 16;
/// Maximum `wake_on` event subscriptions per wait timer (`CWE-400`).
pub const MAX_EVENTS_PER_TIMER: usize = 8;
/// Maximum label byte length (`CWE-20`).
pub const MAX_LABEL_BYTES: usize = 128;
/// Maximum identifier byte length (`CWE-20`).
pub const MAX_ID_BYTES: usize = 128;
/// Hard byte cap for persisted wait-board snapshots (`CWE-400`).
pub const MAX_PERSIST_BYTES: usize = 1_048_576;
/// Hard entry cap when loading a persisted snapshot (`CWE-400`).
pub const MAX_PERSIST_ENTRIES: usize = 2_048;

/// Errors returned by [`WaitBoard`] operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WaitError {
    #[error("invalid identifier")]
    InvalidId,
    #[error("invalid label")]
    InvalidLabel,
    #[error("duration must be between {MIN_WAIT_SECS} and {MAX_WAIT_SECS} seconds")]
    InvalidDuration,
    #[error("at most {MAX_EVENTS_PER_TIMER} wake_on events are allowed")]
    TooManyEvents,
    #[error("active timer limit reached ({limit})")]
    TooManyActive { limit: usize },
    #[error("session wait budget exceeded ({budget_secs}s)")]
    BudgetExceeded { budget_secs: u64 },
    #[error("wait timer not found")]
    NotFound,
    #[error("wait board persistence failed: {0}")]
    Persistence(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitBoardDisk {
    schema: String,
    max_active: usize,
    budget_secs: u64,
    next_seq: u64,
    entries: Vec<WaitSnapshot>,
    spent_secs: BTreeMap<String, u64>,
}

/// Resolution state of a wait timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    Active,
    Timer,
    Event,
    Cancelled,
}

/// Parameters for registering a new wait timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitRequest {
    pub label: String,
    pub duration_secs: u64,
    #[serde(default)]
    pub wake_on: Vec<String>,
}

/// Immutable snapshot of one wait timer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitSnapshot {
    pub id: String,
    pub session_id: String,
    pub label: String,
    pub wake_on: Vec<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub resolved_at_ms: Option<u64>,
    pub reason: WaitReason,
    pub event_id: Option<String>,
}

impl WaitSnapshot {
    /// Returns `true` when the wait timer has not yet resolved.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.reason == WaitReason::Active
    }

    /// Returns non-negative remaining milliseconds at `now_ms`.
    #[must_use]
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        if !self.is_active() {
            return 0;
        }
        self.expires_at_ms.saturating_sub(now_ms)
    }
}

/// Candidate work unit gated on zero or more wait timer IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitGatedTask {
    pub id: String,
    pub blocked_by: Vec<String>,
}

#[derive(Debug)]
struct WaitEntry {
    snap: WaitSnapshot,
    notify: Arc<Notify>,
}

/// Deterministic, session-isolated, non-interrupting parallel wait board.
#[derive(Debug)]
pub struct WaitBoard {
    max_active: usize,
    budget_secs: u64,
    next_seq: u64,
    entries: BTreeMap<String, WaitEntry>,
    spent_secs: BTreeMap<String, u64>,
}

impl Default for WaitBoard {
    fn default() -> Self {
        Self::new(MAX_ACTIVE_PER_SESSION, DEFAULT_BUDGET_SECS)
    }
}

impl WaitBoard {
    /// Creates a new board clamping `max_active` into `1..=MAX_ACTIVE_PER_SESSION`.
    #[must_use]
    pub fn new(max_active: usize, budget_secs: u64) -> Self {
        let clamped_active = if max_active == 0 || max_active > MAX_ACTIVE_PER_SESSION {
            MAX_ACTIVE_PER_SESSION
        } else {
            max_active
        };
        let clamped_budget = if budget_secs == 0 {
            DEFAULT_BUDGET_SECS
        } else {
            budget_secs
        };
        Self {
            max_active: clamped_active,
            budget_secs: clamped_budget,
            next_seq: 1,
            entries: BTreeMap::new(),
            spent_secs: BTreeMap::new(),
        }
    }

    /// Registers a bounded parallel wait timer and returns its snapshot plus reactive [`Notify`].
    pub fn register(
        &mut self,
        session_id: &str,
        req: &WaitRequest,
        now_ms: u64,
    ) -> Result<(WaitSnapshot, Arc<Notify>), WaitError> {
        // SECURITY: validate identifiers, label, duration, and event count before mutating state (CWE-20, CWE-400).
        if !valid_id(session_id) {
            return Err(WaitError::InvalidId);
        }
        let label = clean_label(&req.label).ok_or(WaitError::InvalidLabel)?;
        if !(MIN_WAIT_SECS..=MAX_WAIT_SECS).contains(&req.duration_secs) {
            return Err(WaitError::InvalidDuration);
        }
        if req.wake_on.len() > MAX_EVENTS_PER_TIMER {
            return Err(WaitError::TooManyEvents);
        }
        let mut wake_set = BTreeSet::new();
        for ev in &req.wake_on {
            if !valid_id(ev) {
                return Err(WaitError::InvalidId);
            }
            wake_set.insert(ev.clone());
        }

        self.expire_due(now_ms);

        let active_count = self
            .entries
            .values()
            .filter(|e| e.snap.session_id == session_id && e.snap.is_active())
            .count();
        if active_count >= self.max_active {
            return Err(WaitError::TooManyActive {
                limit: self.max_active,
            });
        }
        let spent = self.spent_secs.get(session_id).copied().unwrap_or(0);
        if spent.saturating_add(req.duration_secs) > self.budget_secs {
            return Err(WaitError::BudgetExceeded {
                budget_secs: self.budget_secs,
            });
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let id = format!("wt-{seq:06}");
        let expires_at_ms = now_ms.saturating_add(req.duration_secs.saturating_mul(1_000));
        let notify = Arc::new(Notify::new());
        let snap = WaitSnapshot {
            id: id.clone(),
            session_id: session_id.to_string(),
            label,
            wake_on: wake_set.into_iter().collect(),
            created_at_ms: now_ms,
            expires_at_ms,
            resolved_at_ms: None,
            reason: WaitReason::Active,
            event_id: None,
        };
        self.spent_secs.insert(
            session_id.to_string(),
            spent.saturating_add(req.duration_secs),
        );
        self.entries.insert(
            id,
            WaitEntry {
                snap: snap.clone(),
                notify: Arc::clone(&notify),
            },
        );
        Ok((snap, notify))
    }

    /// Expires any active timers whose deadline is `<= now_ms` and wakes their waiters.
    pub fn expire_due(&mut self, now_ms: u64) -> Vec<WaitSnapshot> {
        let mut expired = Vec::new();
        for entry in self.entries.values_mut() {
            if entry.snap.is_active() && now_ms >= entry.snap.expires_at_ms {
                resolve_entry(entry, WaitReason::Timer, None, now_ms);
                expired.push(entry.snap.clone());
            }
        }
        expired
    }

    /// Returns a timer snapshot owned by `session_id`, or [`WaitError::NotFound`] (`CWE-639`).
    pub fn get(
        &mut self,
        session_id: &str,
        wait_id: &str,
        now_ms: u64,
    ) -> Result<WaitSnapshot, WaitError> {
        // SECURITY: reject cross-session access uniformly with NotFound (CWE-203, CWE-639).
        if !valid_id(session_id) || !valid_id(wait_id) {
            return Err(WaitError::NotFound);
        }
        self.expire_due(now_ms);
        self.entries
            .get(wait_id)
            .filter(|e| e.snap.session_id == session_id)
            .map(|e| e.snap.clone())
            .ok_or(WaitError::NotFound)
    }

    /// Cancels an active timer owned by `session_id` and wakes async waiters immediately.
    pub fn cancel(
        &mut self,
        session_id: &str,
        wait_id: &str,
        now_ms: u64,
    ) -> Result<WaitSnapshot, WaitError> {
        if !valid_id(session_id) || !valid_id(wait_id) {
            return Err(WaitError::NotFound);
        }
        self.expire_due(now_ms);
        let entry = self
            .entries
            .get_mut(wait_id)
            .filter(|e| e.snap.session_id == session_id)
            .ok_or(WaitError::NotFound)?;
        resolve_entry(entry, WaitReason::Cancelled, None, now_ms);
        Ok(entry.snap.clone())
    }

    /// Wakes every active timer in `session_id` subscribed to `event_id`.
    pub fn resolve_event(
        &mut self,
        session_id: &str,
        event_id: &str,
        now_ms: u64,
    ) -> Result<Vec<WaitSnapshot>, WaitError> {
        if !valid_id(session_id) || !valid_id(event_id) {
            return Err(WaitError::InvalidId);
        }
        self.expire_due(now_ms);
        let mut woken = Vec::new();
        for entry in self.entries.values_mut() {
            if entry.snap.session_id == session_id
                && entry.snap.is_active()
                && entry.snap.wake_on.iter().any(|ev| ev == event_id)
            {
                resolve_entry(entry, WaitReason::Event, Some(event_id.to_string()), now_ms);
                woken.push(entry.snap.clone());
            }
        }
        Ok(woken)
    }

    /// Returns independent tasks for `session_id` whose `blocked_by` wait IDs are all resolved.
    /// Unknown or cross-session blocker IDs remain blocked (fail-closed, `CWE-639`).
    pub fn ready_tasks(
        &mut self,
        session_id: &str,
        tasks: &[WaitGatedTask],
        now_ms: u64,
    ) -> Vec<WaitGatedTask> {
        if !valid_id(session_id) {
            return Vec::new();
        }
        self.expire_due(now_ms);
        tasks
            .iter()
            .filter(|task| {
                task.blocked_by.iter().all(|wid| {
                    self.entries
                        .get(wid)
                        .is_some_and(|e| e.snap.session_id == session_id && !e.snap.is_active())
                })
            })
            .cloned()
            .collect()
    }

    /// Lists all wait timers owned by `session_id`.
    pub fn list(&mut self, session_id: &str, now_ms: u64) -> Vec<WaitSnapshot> {
        if !valid_id(session_id) {
            return Vec::new();
        }
        self.expire_due(now_ms);
        self.entries
            .values()
            .filter(|e| e.snap.session_id == session_id)
            .map(|e| e.snap.clone())
            .collect()
    }

    /// Atomically persists the board snapshot as bounded JSON (`WAIT-05`, `CWE-22`, `CWE-59`, `CWE-400`).
    pub fn save_to_file(&self, path: &Path) -> Result<(), WaitError> {
        // SECURITY: refuse symlink destinations before writing or renaming (CWE-59).
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WaitError::Persistence(
                    "target is not a regular file".into(),
                ));
            }
        }
        let disk = WaitBoardDisk {
            schema: "nexus.wait-board.v1".into(),
            max_active: self.max_active,
            budget_secs: self.budget_secs,
            next_seq: self.next_seq,
            entries: self.entries.values().map(|e| e.snap.clone()).collect(),
            spent_secs: self.spent_secs.clone(),
        };
        if disk.entries.len() > MAX_PERSIST_ENTRIES {
            return Err(WaitError::Persistence("entry count exceeds cap".into()));
        }
        let encoded = serde_json::to_vec_pretty(&disk)
            .map_err(|e| WaitError::Persistence(format!("encode: {e}")))?;
        if encoded.len() > MAX_PERSIST_BYTES {
            return Err(WaitError::Persistence("snapshot exceeds 1 MiB cap".into()));
        }
        let parent = path
            .parent()
            .ok_or_else(|| WaitError::Persistence("missing parent directory".into()))?;
        std::fs::create_dir_all(parent)
            .map_err(|e| WaitError::Persistence(format!("mkdir: {e}")))?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| WaitError::Persistence("invalid filename".into()))?;
        let tmp_path = parent.join(format!(".{fname}.tmp.{}", std::process::id()));
        {
            let mut file = std::fs::File::create(&tmp_path)
                .map_err(|e| WaitError::Persistence(format!("create tmp: {e}")))?;
            file.write_all(&encoded)
                .map_err(|e| WaitError::Persistence(format!("write tmp: {e}")))?;
            file.sync_all()
                .map_err(|e| WaitError::Persistence(format!("sync tmp: {e}")))?;
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| WaitError::Persistence(format!("rename tmp: {e}")))?;
        Ok(())
    }

    /// Loads a persisted board snapshot, rebuilding reactive [`Notify`] handles (`WAIT-05`).
    pub fn load_from_file(path: &Path) -> Result<Self, WaitError> {
        // SECURITY: reject symlinks, non-regular files, and oversized snapshots (CWE-59, CWE-400).
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| WaitError::Persistence(format!("stat: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(WaitError::Persistence(
                "source is not a regular file".into(),
            ));
        }
        if meta.len() > MAX_PERSIST_BYTES as u64 {
            return Err(WaitError::Persistence("snapshot exceeds 1 MiB cap".into()));
        }
        let bytes =
            std::fs::read(path).map_err(|e| WaitError::Persistence(format!("read: {e}")))?;
        if bytes.len() > MAX_PERSIST_BYTES {
            return Err(WaitError::Persistence("snapshot exceeds 1 MiB cap".into()));
        }
        let disk: WaitBoardDisk = serde_json::from_slice(&bytes)
            .map_err(|e| WaitError::Persistence(format!("decode: {e}")))?;
        if disk.schema != "nexus.wait-board.v1" {
            return Err(WaitError::Persistence("unsupported schema".into()));
        }
        if disk.entries.len() > MAX_PERSIST_ENTRIES {
            return Err(WaitError::Persistence("entry count exceeds cap".into()));
        }
        let mut board = Self::new(disk.max_active, disk.budget_secs);
        board.next_seq = disk.next_seq.max(1);
        for (sid, spent) in disk.spent_secs {
            if !valid_id(&sid) {
                return Err(WaitError::InvalidId);
            }
            board.spent_secs.insert(sid, spent);
        }
        for snap in disk.entries {
            if !valid_id(&snap.id) || !valid_id(&snap.session_id) {
                return Err(WaitError::InvalidId);
            }
            if clean_label(&snap.label).is_none() {
                return Err(WaitError::InvalidLabel);
            }
            if snap.wake_on.len() > MAX_EVENTS_PER_TIMER
                || !snap.wake_on.iter().all(|ev| valid_id(ev))
            {
                return Err(WaitError::InvalidId);
            }
            board.entries.insert(
                snap.id.clone(),
                WaitEntry {
                    snap,
                    notify: Arc::new(Notify::new()),
                },
            );
        }
        Ok(board)
    }
}

fn resolve_entry(entry: &mut WaitEntry, reason: WaitReason, event_id: Option<String>, now_ms: u64) {
    if !entry.snap.is_active() {
        return;
    }
    entry.snap.reason = reason;
    entry.snap.event_id = event_id;
    entry.snap.resolved_at_ms = Some(now_ms);
    entry.notify.notify_waiters();
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_BYTES && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn clean_label(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_LABEL_BYTES
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_and_budget_fail_closed() {
        let mut board = WaitBoard::new(2, 1_000);
        let err = board
            .register(
                "sess-1",
                &WaitRequest {
                    label: "too-short".into(),
                    duration_secs: 0,
                    wake_on: vec![],
                },
                0,
            )
            .unwrap_err();
        assert_eq!(err, WaitError::InvalidDuration);

        let err = board
            .register(
                "sess-1",
                &WaitRequest {
                    label: "too-long".into(),
                    duration_secs: MAX_WAIT_SECS + 1,
                    wake_on: vec![],
                },
                0,
            )
            .unwrap_err();
        assert_eq!(err, WaitError::InvalidDuration);

        board
            .register(
                "sess-1",
                &WaitRequest {
                    label: "first".into(),
                    duration_secs: 600,
                    wake_on: vec![],
                },
                0,
            )
            .unwrap();
        let err = board
            .register(
                "sess-1",
                &WaitRequest {
                    label: "budget".into(),
                    duration_secs: 401,
                    wake_on: vec![],
                },
                0,
            )
            .unwrap_err();
        assert_eq!(err, WaitError::BudgetExceeded { budget_secs: 1_000 });

        board
            .register(
                "sess-1",
                &WaitRequest {
                    label: "second".into(),
                    duration_secs: 400,
                    wake_on: vec![],
                },
                0,
            )
            .unwrap();
        let err = board
            .register(
                "sess-1",
                &WaitRequest {
                    label: "third".into(),
                    duration_secs: 1,
                    wake_on: vec![],
                },
                0,
            )
            .unwrap_err();
        assert_eq!(err, WaitError::TooManyActive { limit: 2 });
    }

    #[test]
    fn parallel_ready_tasks_reactive_wakeup_and_session_isolation() {
        let mut board = WaitBoard::default();
        let (s1, _n1) = board
            .register(
                "sess-a",
                &WaitRequest {
                    label: "compile".into(),
                    duration_secs: 120,
                    wake_on: vec!["job-build".into()],
                },
                1_000,
            )
            .unwrap();
        let (s2, _n2) = board
            .register(
                "sess-a",
                &WaitRequest {
                    label: "render".into(),
                    duration_secs: 300,
                    wake_on: vec!["job-render".into()],
                },
                1_000,
            )
            .unwrap();

        // Cross-session access fails uniformly with NotFound (CWE-639).
        assert_eq!(board.get("sess-b", &s1.id, 1_000), Err(WaitError::NotFound));
        assert_eq!(
            board.cancel("sess-b", &s1.id, 1_000),
            Err(WaitError::NotFound)
        );
        assert!(board
            .resolve_event("sess-b", "job-build", 1_000)
            .unwrap()
            .is_empty());

        let tasks = vec![
            WaitGatedTask {
                id: "write-doc".into(),
                blocked_by: vec![],
            },
            WaitGatedTask {
                id: "run-tests".into(),
                blocked_by: vec![s1.id.clone()],
            },
            WaitGatedTask {
                id: "upload".into(),
                blocked_by: vec![s2.id.clone()],
            },
            WaitGatedTask {
                id: "unknown".into(),
                blocked_by: vec!["wt-999999".into()],
            },
        ];
        let ready = board.ready_tasks("sess-a", &tasks, 2_000);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, "write-doc");

        let woken = board.resolve_event("sess-a", "job-build", 5_000).unwrap();
        assert_eq!(woken.len(), 1);
        assert_eq!(woken[0].reason, WaitReason::Event);
        assert_eq!(woken[0].event_id.as_deref(), Some("job-build"));

        let ready = board.ready_tasks("sess-a", &tasks, 5_000);
        let ids: Vec<&str> = ready.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["write-doc", "run-tests"]);

        let snap2 = board.get("sess-a", &s2.id, 301_000).unwrap();
        assert_eq!(snap2.reason, WaitReason::Timer);
        assert_eq!(snap2.remaining_ms(301_000), 0);
    }

    #[test]
    fn atomic_persistence_round_trips_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("nexus-wait-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("wait-board.json");

        let mut board = WaitBoard::new(8, 3_600);
        let (snap, _) = board
            .register(
                "sess-p",
                &WaitRequest {
                    label: "index".into(),
                    duration_secs: 60,
                    wake_on: vec!["evt-done".into()],
                },
                10_000,
            )
            .unwrap();
        board.save_to_file(&path).unwrap();

        let mut loaded = WaitBoard::load_from_file(&path).unwrap();
        let got = loaded.get("sess-p", &snap.id, 15_000).unwrap();
        assert_eq!(got.label, "index");
        assert!(got.is_active());

        let woken = loaded.resolve_event("sess-p", "evt-done", 20_000).unwrap();
        assert_eq!(woken.len(), 1);
        assert_eq!(woken[0].reason, WaitReason::Event);

        std::fs::write(&path, r#"{"schema":"bad","max_active":1,"budget_secs":1,"next_seq":1,"entries":[],"spent_secs":{}}"#).unwrap();
        assert!(matches!(
            WaitBoard::load_from_file(&path),
            Err(WaitError::Persistence(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
