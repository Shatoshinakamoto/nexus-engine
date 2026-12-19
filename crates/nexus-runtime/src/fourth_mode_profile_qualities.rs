// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_profile_qualities.rs
// @security NIST SP 800-53 SC-5 / SC-6 / CP-10 / SI-4 / AU-12 / SC-4, NIST SSDF PW.5,
//           OWASP ASVS L2 V11.1, CWE-20 / CWE-345 / CWE-400 / CWE-662 / CWE-770
// Purpose: the remaining fourth mode Domain IX / X profile qualities (extended rows
//   CAP-1424..1476 and CAP-1501..1553, 2026-12-08), applied to every typed event of
//   fourth_mode_profiles.rs (16 bases: 6-port head, interrupt, math, SAT/regex, COPY_SPAN,
//   type-checker co-loop, proof receipt, contrastive step; uncertainty split, abstention,
//   EC-05, CONTRADICTS, firewall, unlearning, bisection, supply guard):
//     P4  `run_under_sla`: per-request contract (input bytes, output frame bytes, worst-case
//         latency). Oversized input is refused before the operation runs; a late operation is
//         answered with a latency breach at the deadline (fail closed); an oversized result is
//         a breach.
//     P5  `EventJournal`: append-only, checksummed journal of P1 frames with fsync'd savepoints;
//         `recover` keeps exactly the events up to the last intact savepoint (a torn or
//         corrupted tail after a crash is cut off), `rollback_to` returns to a savepoint.
//     P6  `publish_event`: every event committed by the P2 gate is published on the shared
//         telemetry bus (topic `fourth_mode_ix_x`, id = event kind) and so reaches desktop and
//         CLI through GET /v1/nexus/telemetry/stream (60 Hz coalescing per id).
//     P7  tenant isolation uses the shared `tenancy` module directly (sealed, namespaced
//         per (tenant, workspace)); `TenantEventLog` keeps typed events per scope.
//     P9  `run_power_scaled`: a batch of base operations runs at the width the shared
//         `power_budget` policy allows for the live (or given) headroom.
//     P10 `event_divergence`: the same operation answered by several slices -> epistemic
//         disagreement via the shared `uncertainty` module (vector divergence for numeric
//         outputs, BALD mutual information over claim votes for discrete ones).
// Inputs:  typed events (from base primitives; UNTRUSTED when they come from a model), journal
//   files (local), tenant scopes. Outputs: verdicts, journals, telemetry.
// Security: bounded inputs and journal records (CWE-400, CWE-770); per-record SHA-256 and a
//   savepoint fsync (CWE-345, NIST CP-10); deadlines never wait on a stuck worker (CWE-662).
// Dependencies: std, sha2, sibling modules (fourth_mode_profiles, telemetry_bus, tenancy,
//   power_budget, uncertainty).
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_profiles::{decode_frame, encode_frame, TypedEvent};
use crate::power_budget::PowerScale;
use crate::telemetry_bus::{publish, TelemetryKind};
use crate::tenancy::{ScopeKeys, TenantVault};
use crate::uncertainty::{decompose_categorical, vector_divergence, Uncertainty};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// P4: SLA contract
// =============================================================================

/// Per-request SLA contract.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SlaContract {
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_latency: Duration,
}

/// Result of [`run_under_sla`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SlaOutcome {
    Ok {
        event: TypedEvent,
        latency_us: u64,
        frame_bytes: usize,
    },
    /// Refused before running (input over the contract).
    Refused { reason: String },
    /// Ran but broke the contract (`latency` or `output`), or failed.
    Breach { kind: String, detail: String },
}

/// Runs `op` under `c`. The operation runs on a worker thread; at the deadline the caller gets
/// a latency breach and never waits longer (the worker is left to finish and its result is
/// dropped).
pub fn run_under_sla<F>(c: &SlaContract, input_bytes: usize, op: F) -> SlaOutcome
where
    F: FnOnce() -> Result<TypedEvent> + Send + 'static,
{
    // SECURITY: bound the work before doing any of it (CWE-400).
    if input_bytes > c.max_input_bytes {
        return SlaOutcome::Refused {
            reason: format!(
                "input {input_bytes} B over the {} B contract",
                c.max_input_bytes
            ),
        };
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let start = Instant::now();
    let spawned = std::thread::Builder::new()
        .name("fm-sla".into())
        .spawn(move || {
            let _ = tx.send(op());
        });
    if spawned.is_err() {
        return SlaOutcome::Breach {
            kind: "spawn".into(),
            detail: "worker could not start".into(),
        };
    }
    match rx.recv_timeout(c.max_latency) {
        Err(_) => SlaOutcome::Breach {
            kind: "latency".into(),
            detail: format!("no result within {} ms", c.max_latency.as_millis()),
        },
        Ok(Err(e)) => SlaOutcome::Breach {
            kind: "error".into(),
            detail: e.to_string(),
        },
        Ok(Ok(ev)) => {
            let latency_us = start.elapsed().as_micros() as u64;
            match encode_frame(&ev) {
                Err(e) => SlaOutcome::Breach {
                    kind: "output".into(),
                    detail: e.to_string(),
                },
                Ok(f) if f.len() > c.max_output_bytes => SlaOutcome::Breach {
                    kind: "output".into(),
                    detail: format!("frame {} B over {} B", f.len(), c.max_output_bytes),
                },
                Ok(f) => SlaOutcome::Ok {
                    event: ev,
                    latency_us,
                    frame_bytes: f.len(),
                },
            }
        }
    }
}

// =============================================================================
// P5: savepoint journal
// =============================================================================

const REC_FRAME: u8 = 1;
const REC_SAVEPOINT: u8 = 2;
/// Largest journal record payload.
pub const MAX_RECORD: usize = 2 << 20;
/// Largest journal file `recover` reads.
pub const MAX_JOURNAL: u64 = 1 << 30;

/// Append-only, checksummed journal of typed events with durable savepoints.
pub struct EventJournal {
    path: PathBuf,
    file: std::fs::File,
    next_savepoint: u64,
    /// Byte offset just after each savepoint, by id.
    savepoints: Vec<(u64, u64)>,
}

fn record(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(payload.len() + 37);
    r.push(tag);
    r.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    r.extend_from_slice(payload);
    let h = Sha256::digest(&r);
    r.extend_from_slice(&h);
    r
}

/// What [`EventJournal::recover`] found.
#[derive(Debug, Clone, PartialEq)]
pub struct Recovered {
    pub events: Vec<TypedEvent>,
    pub savepoint: Option<u64>,
    /// Bytes cut off after the last intact savepoint (uncommitted or torn tail).
    pub discarded_bytes: u64,
}

impl EventJournal {
    /// Opens (creating if needed) and recovers a journal: the file is truncated to its last
    /// intact savepoint before new records are appended.
    ///
    /// # Errors
    /// I/O errors, a symlink path, or a file over [`MAX_JOURNAL`].
    pub fn open(path: &Path) -> Result<(Self, Recovered)> {
        let rec = Self::recover(path)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| bad(format!("journal: {e}")))?;
        let mut j = EventJournal {
            path: path.to_path_buf(),
            file,
            next_savepoint: rec.savepoint.map_or(0, |s| s + 1),
            savepoints: vec![],
        };
        // rebuild savepoint offsets
        j.savepoints = scan(&std::fs::read(path).map_err(|e| bad(e.to_string()))?).1;
        j.file
            .seek(SeekFrom::End(0))
            .map_err(|e| bad(e.to_string()))?;
        Ok((j, rec))
    }

    /// Appends an event (not durable until the next savepoint).
    ///
    /// # Errors
    /// Encoding or I/O errors.
    pub fn append(&mut self, ev: &TypedEvent) -> Result<()> {
        let f = encode_frame(ev)?;
        if f.len() > MAX_RECORD {
            return Err(bad("event frame too large for the journal"));
        }
        self.file
            .write_all(&record(REC_FRAME, &f))
            .map_err(|e| bad(e.to_string()))
    }

    /// Writes a savepoint and fsyncs: everything appended so far survives a crash.
    ///
    /// # Errors
    /// I/O errors.
    pub fn savepoint(&mut self) -> Result<u64> {
        let id = self.next_savepoint;
        self.file
            .write_all(&record(REC_SAVEPOINT, &id.to_le_bytes()))
            .map_err(|e| bad(e.to_string()))?;
        // SECURITY/DURABILITY: the savepoint is only reported after it is on disk (NIST CP-10).
        self.file.sync_all().map_err(|e| bad(e.to_string()))?;
        let off = self
            .file
            .stream_position()
            .map_err(|e| bad(e.to_string()))?;
        self.savepoints.push((id, off));
        self.next_savepoint += 1;
        Ok(id)
    }

    /// Drops everything after savepoint `id` (transaction rollback).
    ///
    /// # Errors
    /// Unknown savepoint or I/O errors.
    pub fn rollback_to(&mut self, id: u64) -> Result<()> {
        let off = self
            .savepoints
            .iter()
            .find(|(s, _)| *s == id)
            .map(|(_, o)| *o)
            .ok_or_else(|| bad("unknown savepoint"))?;
        self.file.set_len(off).map_err(|e| bad(e.to_string()))?;
        self.file.sync_all().map_err(|e| bad(e.to_string()))?;
        self.file
            .seek(SeekFrom::Start(off))
            .map_err(|e| bad(e.to_string()))?;
        self.savepoints.retain(|(s, _)| *s <= id);
        self.next_savepoint = id + 1;
        Ok(())
    }

    /// Path of the journal file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads `path`, keeps the events up to the last intact savepoint and truncates the file
    /// there. A missing file is created empty.
    ///
    /// # Errors
    /// I/O errors, a symlink, or a file over [`MAX_JOURNAL`].
    pub fn recover(path: &Path) -> Result<Recovered> {
        if let Ok(m) = std::fs::symlink_metadata(path) {
            // SECURITY: never follow a planted symlink (CWE-59).
            if !m.is_file() || m.len() > MAX_JOURNAL {
                return Err(bad("journal must be a regular file under the size limit"));
            }
        } else {
            std::fs::write(path, b"").map_err(|e| bad(e.to_string()))?;
        }
        let mut buf = Vec::new();
        std::fs::File::open(path)
            .and_then(|mut f| f.read_to_end(&mut buf))
            .map_err(|e| bad(e.to_string()))?;
        let (good_end, sps, events) = {
            let (end, sps) = scan(&buf);
            (end, sps, events_until(&buf, end)?)
        };
        let discarded = buf.len() as u64 - good_end;
        if discarded > 0 {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .map_err(|e| bad(e.to_string()))?;
            f.set_len(good_end).map_err(|e| bad(e.to_string()))?;
            f.sync_all().map_err(|e| bad(e.to_string()))?;
        }
        Ok(Recovered {
            events,
            savepoint: sps.last().map(|s| s.0),
            discarded_bytes: discarded,
        })
    }
}

/// Returns (offset after the last intact savepoint, savepoints) for a journal image.
fn scan(buf: &[u8]) -> (u64, Vec<(u64, u64)>) {
    let mut off = 0usize;
    let mut end = 0u64;
    let mut sps = Vec::new();
    while off + 5 + 32 <= buf.len() {
        let tag = buf[off];
        let len =
            u32::from_le_bytes([buf[off + 1], buf[off + 2], buf[off + 3], buf[off + 4]]) as usize;
        if len > MAX_RECORD
            || off + 5 + len + 32 > buf.len()
            || !(tag == REC_FRAME || tag == REC_SAVEPOINT)
        {
            break;
        }
        let body = &buf[off..off + 5 + len];
        if Sha256::digest(body).as_slice() != &buf[off + 5 + len..off + 5 + len + 32] {
            break; // torn or corrupted record: nothing after it is trusted
        }
        off += 5 + len + 32;
        if tag == REC_SAVEPOINT && len == 8 {
            let id = u64::from_le_bytes(body[5..13].try_into().unwrap_or([0; 8]));
            end = off as u64;
            sps.push((id, end));
        }
    }
    (end, sps)
}

fn events_until(buf: &[u8], end: u64) -> Result<Vec<TypedEvent>> {
    let mut off = 0usize;
    let mut out = Vec::new();
    while (off as u64) < end {
        let tag = buf[off];
        let len =
            u32::from_le_bytes([buf[off + 1], buf[off + 2], buf[off + 3], buf[off + 4]]) as usize;
        if tag == REC_FRAME {
            out.push(decode_frame(&buf[off + 5..off + 5 + len])?);
        }
        off += 5 + len + 32;
    }
    Ok(out)
}

// =============================================================================
// P6: telemetry wiring
// =============================================================================

/// Telemetry topic of fourth mode Domain IX / X events.
pub const TELEMETRY_TOPIC: &str = "fourth_mode_ix_x";

/// Publishes one committed event on the shared telemetry bus. The value is the event's main
/// number (1/0 for decisions); `done` marks a final decision. Returns true when delivered now.
pub fn publish_event(ev: &TypedEvent) -> bool {
    let (kind, value) = match ev {
        TypedEvent::Uncertainty { split, .. } => (TelemetryKind::Epistemic, split.epistemic),
        TypedEvent::Head { ports, .. } => (
            TelemetryKind::Epistemic,
            ports.h_epistemic.sigma_epistemic as f64,
        ),
        TypedEvent::Math { value, .. } | TypedEvent::Interrupt { value, .. } => {
            (TelemetryKind::Progress, *value)
        }
        TypedEvent::Sat { assignment, .. } => (
            TelemetryKind::Progress,
            f64::from(u8::from(assignment.is_some())),
        ),
        TypedEvent::Regex { ok, .. } => (TelemetryKind::Progress, f64::from(u8::from(*ok))),
        TypedEvent::CopySpan { tag, .. } => (TelemetryKind::Progress, tag.len as f64),
        TypedEvent::Proof { receipt, .. } => (
            TelemetryKind::Progress,
            f64::from(u8::from(receipt.verified)),
        ),
        TypedEvent::Contradicts(_) => (TelemetryKind::Progress, 1.0),
        TypedEvent::Firewall { admitted, .. } => {
            (TelemetryKind::Progress, f64::from(u8::from(*admitted)))
        }
        TypedEvent::Bisect {
            first_bad,
            generations,
            ..
        } => (
            TelemetryKind::Progress,
            *first_bad as f64 / (*generations).max(1) as f64,
        ),
        TypedEvent::SupplyGuard { allowed, .. } => {
            (TelemetryKind::Progress, f64::from(u8::from(*allowed)))
        }
        TypedEvent::TypeTrap { traps, .. } => (TelemetryKind::Progress, traps.len() as f64),
        TypedEvent::Contrastive { token, .. } => (TelemetryKind::Progress, *token as f64),
        TypedEvent::Abstain { abstained, .. } => {
            (TelemetryKind::Epistemic, f64::from(u8::from(*abstained)))
        }
        TypedEvent::Ec05 { accepted, .. } => {
            (TelemetryKind::Progress, f64::from(u8::from(*accepted)))
        }
        TypedEvent::Unlearn {
            rows, remaining, ..
        } => (
            TelemetryKind::Coverage,
            (rows.len() - remaining.len().min(rows.len())) as f64,
        ),
    };
    let value = if value.is_finite() { value } else { 0.0 };
    publish(TELEMETRY_TOPIC, ev.kind_name(), kind, value, None, true)
}

// =============================================================================
// P7: per-tenant event log
// =============================================================================

/// Typed events kept per (tenant, workspace) in a [`TenantVault`]: sealed with the scope's key
/// under a namespaced slot, so one tenant can neither read nor overwrite another's log.
#[derive(Default)]
pub struct TenantEventLog {
    vault: TenantVault,
}

impl TenantEventLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `ev` to the scope's log.
    ///
    /// # Errors
    /// Sealing / encoding errors.
    pub fn append(&mut self, keys: &ScopeKeys, ev: &TypedEvent) -> Result<()> {
        let mut log = self.read(keys)?;
        log.push(ev.clone());
        let bytes = serde_json::to_vec(&log).map_err(|e| bad(e.to_string()))?;
        self.vault.put(keys, "fourth_mode_ix_x/events", &bytes)
    }

    /// Reads the scope's log (empty when none).
    ///
    /// # Errors
    /// A sealed blob that does not open under this scope.
    pub fn read(&self, keys: &ScopeKeys) -> Result<Vec<TypedEvent>> {
        match self.vault.get(keys, "fourth_mode_ix_x/events")? {
            None => Ok(vec![]),
            Some(b) => serde_json::from_slice(&b).map_err(|e| bad(e.to_string())),
        }
    }

    /// Underlying vault (for audits / tests).
    pub fn vault(&self) -> &TenantVault {
        &self.vault
    }
}

// =============================================================================
// P9: power-scaled batches
// =============================================================================

/// Runs at most `scale.allowed(ops.len())` of the operations, in parallel waves of
/// `scale.max_concurrency`; returns the events produced (in order). Operations past the allowed
/// count are not run (deferred to a later pass).
///
/// # Errors
/// The first operation error.
pub fn run_power_scaled(
    scale: &PowerScale,
    ops: Vec<Box<dyn FnOnce() -> Result<TypedEvent> + Send>>,
) -> Result<Vec<TypedEvent>> {
    let allowed = scale.allowed(ops.len());
    let width = scale.max_concurrency.max(1);
    let mut out = Vec::with_capacity(allowed);
    let mut it = ops.into_iter().take(allowed);
    loop {
        let wave: Vec<_> = it.by_ref().take(width).collect();
        if wave.is_empty() {
            break;
        }
        let results: Vec<Result<TypedEvent>> = std::thread::scope(|s| {
            let hs: Vec<_> = wave.into_iter().map(|f| s.spawn(f)).collect();
            hs.into_iter()
                .map(|h| h.join().unwrap_or_else(|_| Err(bad("operation panicked"))))
                .collect()
        });
        for r in results {
            out.push(r?);
        }
    }
    Ok(out)
}

// =============================================================================
// P10: cross-slice divergence
// =============================================================================

/// Numeric output vector of an event, when it has one.
pub fn event_vector(ev: &TypedEvent) -> Option<Vec<f32>> {
    match ev {
        TypedEvent::Math { value, .. } | TypedEvent::Interrupt { value, .. } => {
            Some(vec![*value as f32])
        }
        TypedEvent::Head { hidden_state, .. } | TypedEvent::Abstain { hidden_state, .. } => {
            Some(hidden_state.clone())
        }
        TypedEvent::Contrastive { expert, .. } => Some(expert.clone()),
        TypedEvent::Uncertainty { split, .. } => {
            Some(vec![split.aleatoric as f32, split.epistemic as f32])
        }
        _ => None,
    }
}

/// Discrete claim of an event (what a slice asserts), used for vote-based divergence and for
/// agreement: the event's canonical JSON, so two slices agree only if every field agrees.
pub fn event_claim(ev: &TypedEvent) -> String {
    serde_json::to_string(ev).unwrap_or_default()
}

/// Divergence report across slices.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Divergence {
    /// `vector` (variance between slice outputs) or `votes` (mutual information, nats).
    pub method: String,
    pub epistemic: f64,
    pub aleatoric: f64,
    /// Fraction of slices agreeing with the most common claim.
    pub agreement: f64,
}

/// Disagreement between `k` slices answering the same request. All events must be the same
/// kind. Numeric outputs use `vector_divergence` (epistemic = variance between slices);
/// discrete claims use BALD over one-hot votes (epistemic = mutual information).
///
/// # Errors
/// Fewer than 2 events, mixed kinds, or mismatched vector lengths.
pub fn event_divergence(events: &[TypedEvent]) -> Result<Divergence> {
    if events.len() < 2 || events.len() > 1024 {
        return Err(bad("need 2..1024 slice events"));
    }
    let k = events[0].kind_code();
    if events.iter().any(|e| e.kind_code() != k) {
        return Err(bad("slice events must be the same kind"));
    }
    let claims: Vec<String> = events.iter().map(event_claim).collect();
    let mut distinct: Vec<&String> = claims.iter().collect();
    distinct.sort();
    distinct.dedup();
    let top = distinct
        .iter()
        .map(|d| claims.iter().filter(|c| c == d).count())
        .max()
        .unwrap_or(0);
    let agreement = top as f64 / claims.len() as f64;
    let vecs: Option<Vec<Vec<f32>>> = events.iter().map(event_vector).collect();
    if let Some(v) = vecs {
        let u: Uncertainty = vector_divergence(&v, None)?;
        return Ok(Divergence {
            method: "vector".into(),
            epistemic: u.epistemic,
            aleatoric: u.aleatoric,
            agreement,
        });
    }
    let dists: Vec<Vec<f32>> = claims
        .iter()
        .map(|c| {
            distinct
                .iter()
                .map(|d| if *d == c { 1.0 } else { 0.0 })
                .collect()
        })
        .collect();
    let cu = decompose_categorical(&dists)?;
    Ok(Divergence {
        method: "votes".into(),
        epistemic: cu.epistemic,
        aleatoric: cu.aleatoric,
        agreement,
    })
}
