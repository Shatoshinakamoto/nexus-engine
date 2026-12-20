//! @security NIST SP 800-53 AC-3 / SI-11, CWE-200, CWE-306, CWE-532.
//! File: crates/nexus-runtime/src/storage_reports.rs
//!
//! Purpose: DRV-11 (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md). Keeps the drive safeguards' report of the last
//! desktop slice run (reads, `storage_guard::StorageReport`) and the last slice fuse (writes,
//! `write_guard::WriteReport`) so NEXUS Desktop can show them on Runtime › Safeguards as a "drive health" card,
//! together with a live drive temperature reading of the models folder's drive when the person turned the
//! `storage_drive_health` switch on.
//!
//! Inputs: reports produced by the runtime's own tasks (trusted, already bounded); the models folder path from the
//! runtime's configuration. No request value reaches the file system here.
//! Outputs: `GET /v1/nexus/storage/reports` -> `{ read, write, integrity, drive, drive_note }` (`integrity`: DRV-10
//! outcomes of the last checked slice run, file names only).
//!
//! Security:
//!  - CWE-306 / CWE-200: the route is a management read (`MANAGEMENT_READ_EXACT` in server.rs): token + local origin,
//!    because the reports describe this computer's drives and the model folders it read or wrote.
//!  - Opt-in sensor (DIAG-2 rule): the drive is only queried while `storage_drive_health` is on; otherwise the
//!    answer says `drive_note: "off"` and nothing touches the device.
//!  - CWE-400: one slot per kind, replaced on each run; nothing grows. The drive query runs on a blocking thread so
//!    a slow device cannot stall the async workers.
//!  - CWE-532: nothing is logged here.
//!
//! Dependencies: nexus-ollama `storage_guard`, `write_guard`, `drive_health`; serde_json; std only otherwise.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::server::RuntimeAppState;

/// One remembered report and when its run finished (Unix seconds).
#[derive(Debug, Clone, Serialize)]
pub struct Stamped<T> {
    pub finished_at: u64,
    pub report: T,
}

/// DRV-10: one file's integrity outcome, by file name only (no folder, CWE-200).
#[derive(Debug, Clone, Serialize)]
pub struct IntegrityItem {
    pub file: String,
    pub outcome: nexus_ollama::integrity_watch::Outcome,
}

/// DIAG-6: the numbers of the last desktop slice run that the public diagnostics report may carry (no paths, no
/// file names, no model names; drive kind only as a coarse class).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SliceRunFacts {
    pub workers: usize,
    pub sweeps: usize,
    /// Ranges whose digests disagreed between sweeps (DRV-16).
    pub wrong_reads: usize,
    /// Of those, ranges a quiet re-read showed were one-off wrong reads (`transient`).
    pub one_off_wrong_reads: usize,
    /// Mean read speed over the sweeps, GiB/s.
    pub read_gib_per_s: f64,
    /// `solid_state`, `rotational` or `unknown`.
    pub drive: &'static str,
}

impl SliceRunFacts {
    /// The facts of one slice-run report.
    pub fn from_report(rep: &nexus_ollama::big_model::RunReport) -> Self {
        let n = rep.sweeps.len().max(1) as f64;
        let drive = match rep.storage.as_ref().map(|s| s.drive_kind) {
            Some(nexus_ollama::storage_guard::DriveKind::SolidState) => "solid_state",
            Some(nexus_ollama::storage_guard::DriveKind::Rotational) => "rotational",
            _ => "unknown",
        };
        Self {
            workers: rep.workers,
            sweeps: rep.sweeps.len(),
            wrong_reads: rep.determinism_mismatched,
            one_off_wrong_reads: rep
                .determinism_rechecks
                .iter()
                .filter(|r| r.verdict == "transient")
                .count(),
            read_gib_per_s: rep.sweeps.iter().map(|s| s.gib_per_s).sum::<f64>() / n,
            drive,
        }
    }
}

/// Slot for the last slice run's public-safe facts (DIAG-6).
static LAST_SLICE_RUN: Mutex<Option<SliceRunFacts>> = Mutex::new(None);

/// Remembers the facts of the last slice run (replaces the previous ones).
pub fn remember_slice_run(facts: SliceRunFacts) {
    if let Ok(mut g) = LAST_SLICE_RUN.lock() {
        *g = Some(facts);
    }
}

/// The facts of the last slice run, if one ran since the runtime started.
pub fn last_slice_run() -> Option<SliceRunFacts> {
    LAST_SLICE_RUN.lock().ok().and_then(|g| g.clone())
}

#[derive(Default)]
struct Last {
    read: Option<Stamped<nexus_ollama::storage_guard::StorageReport>>,
    write: Option<Stamped<nexus_ollama::write_guard::WriteReport>>,
    integrity: Option<Stamped<Vec<IntegrityItem>>>,
}

/// Process-wide slots. A global (not a state field) because desktop tasks run as detached blocking closures.
static LAST: Mutex<Last> = Mutex::new(Last {
    read: None,
    write: None,
    integrity: None,
});

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Remembers the read report of a finished slice run (replaces the previous one).
pub fn remember_read(report: nexus_ollama::storage_guard::StorageReport) {
    if let Ok(mut g) = LAST.lock() {
        g.read = Some(Stamped {
            finished_at: now_secs(),
            report,
        });
    }
}

/// Remembers the write report of a finished slice fuse (replaces the previous one).
pub fn remember_write(report: nexus_ollama::write_guard::WriteReport) {
    if let Ok(mut g) = LAST.lock() {
        g.write = Some(Stamped {
            finished_at: now_secs(),
            report,
        });
    }
}

/// Remembers the integrity outcomes of the last checked run (DRV-10; replaces the previous ones).
pub fn remember_integrity(items: Vec<IntegrityItem>) {
    if let Ok(mut g) = LAST.lock() {
        g.integrity = Some(Stamped {
            finished_at: now_secs(),
            report: items,
        });
    }
}

/// `{ read, write, integrity, drive, drive_note }` as JSON. `drive_note` is `"off"` (switch off, nothing read), `"read"` or
/// `"unavailable"` (the blocking reader stopped unexpectedly).
pub fn snapshot_json(
    drive: Option<nexus_ollama::drive_health::DriveHealth>,
    drive_note: &str,
) -> serde_json::Value {
    let (read, write, integrity) = match LAST.lock() {
        Ok(g) => (
            serde_json::to_value(&g.read).unwrap_or(serde_json::Value::Null),
            serde_json::to_value(&g.write).unwrap_or(serde_json::Value::Null),
            serde_json::to_value(&g.integrity).unwrap_or(serde_json::Value::Null),
        ),
        Err(_) => (
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
    };
    serde_json::json!({
        "read": read,
        "write": write,
        "integrity": integrity,
        "drive": serde_json::to_value(&drive).unwrap_or(serde_json::Value::Null),
        "drive_note": drive_note,
    })
}

/// `GET /v1/nexus/storage/reports` (management read).
pub async fn handle_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let on = state
        .safeguards
        .read()
        .await
        .is_enabled("storage_drive_health");
    if !on {
        return Json(snapshot_json(None, "off")).into_response();
    }
    // SECURITY: the path is the runtime's configured models folder, never a request value (CWE-22).
    let dir = state.models_dir.clone();
    match tokio::task::spawn_blocking(move || nexus_ollama::drive_health::read(&dir)).await {
        Ok(h) => Json(snapshot_json(Some(h), "read")).into_response(),
        Err(_) => Json(snapshot_json(None, "unavailable")).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_without_runs_is_empty_and_says_off() {
        let v = snapshot_json(None, "off");
        assert_eq!(v["drive_note"], "off");
        assert!(v["drive"].is_null());
        // `read` / `write` may be set by another test in this process; both must be null or carry a timestamp.
        for k in ["read", "write"] {
            assert!(v[k].is_null() || v[k]["finished_at"].as_u64().is_some());
        }
    }
}
