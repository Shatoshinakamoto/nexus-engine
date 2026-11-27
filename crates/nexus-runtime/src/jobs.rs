// =============================================================================
// File: crates/nexus-runtime/src/jobs.rs
// Purpose: Long-running work as records with progress, cooperative cancel and
//          resume after restart (`UNX-RUN-20`, P1). Scans and conversions run
//          as jobs; the `download` kind is declared for the `UNX-RUN-08` GPU
//          queue and the `UNX-RUN-27` production kinds but has no fetcher in
//          this build (the P2P pull route stays a documented 501).
// Inputs:  Job creation requests from the `/v1/nexus/jobs/*` routes; specs
//          carry only values the route already allow-listed (`source` and
//          `output_name` passed the same checks as the synchronous routes).
// Outputs: `JobRecord`s and a bounded `JobEvent` ring served over HTTP, plus a
//          machine-local snapshot (`0600`, atomic rename) so a restart reports
//          lost jobs as `interrupted` instead of dropping them (never lost
//          silently - the property `UNX-RUN-08` pins for the queue that builds
//          on this record).
// Trust boundary: Job subjects and events are display-safe, path-free labels;
//          error messages are fixed strings so nothing attacker-controlled is
//          echoed. The cancel flag is an `AtomicBool` read by worker threads
//          with no lock held.
// Security controls:
//   - CWE-400: bounded registry (256 records, finished jobs pruned first),
//     bounded event ring (2048), bounded snapshot (64 finished entries), one
//     conversion job at a time, events served at most 500 per call.
//   - CWE-200: no local paths in records, events or the snapshot; the scan
//     job reports counts only.
//   - CWE-362: one `std::sync::RwLock` for records (short critical sections,
//     never held across an await); cancel flags live outside the lock.
//   - Snapshot writes are atomic (`create_new` temp + rename, `0600` on Unix,
//     NIST SP 800-53 AC-3); a failed write stays memory-only.
// Dependencies: `nexus-detect` (scan hook, UTC formatter), `nexus-ollama`
// (compiler), tokio.
// =============================================================================

//! Job records, progress events, cancel and resume after restart
//! (`UNX-RUN-20`). The shared event stream polls a bounded, monotonic ring -
//! the same shape the desktop redesign consumes; no websockets.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use nexus_detect::acquire::{scan_root_with, ApprovedRoot, Limits};

use crate::error::RuntimeError;
use nexus_ollama::{compile_auto_format, CompileOptions, OutputContainerFormat, QuantPolicy};

/// Most job records kept at once (`CWE-400`).
pub const MAX_JOBS: usize = 256;
/// Bounded event ring (`CWE-400`).
const MAX_EVENTS: usize = 2048;
/// One progress event per this many units, plus every state change.
const PROGRESS_EVERY: u64 = 32;
/// Most events one `events_since` call returns.
pub const MAX_EVENTS_PER_CALL: usize = 500;
/// Finished entries kept in the snapshot.
const SNAPSHOT_FINISHED: usize = 64;

/// What kind of work the record tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobKind {
    /// A read-only store scan over the approved models root.
    Scan,
    /// A conversion to a `.nexus`/`.nxm` output container.
    Convert,
    /// A registry/pull download. The runtime does not fetch (offline
    /// first): the caller is the transport and feeds the chunks through
    /// the composite operate `download_*` ops, which report job progress
    /// (`UNX-RUN-20`; the P2P pull route stays with `UNX-RUN-27`).
    Download,
}

impl JobKind {
    /// Progress unit label for records of this kind.
    pub fn unit(self) -> &'static str {
        match self {
            JobKind::Scan => "files",
            JobKind::Convert => "stages",
            JobKind::Download => "bytes",
        }
    }
}

/// Lifecycle state. `interrupted` is written on restart for every job that
/// was not terminal when the process went away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    Queued,
    Running,
    CancelRequested,
    Cancelled,
    Completed,
    Failed,
    Interrupted,
}

impl JobState {
    /// True when no worker can still change the record.
    pub fn is_terminal(self) -> bool {
        matches!(self, JobState::Cancelled | JobState::Completed | JobState::Failed)
    }
}

/// The persisted record served on the jobs routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    /// `job_` + 24 hex chars.
    pub id: String,
    pub kind: JobKind,
    /// Display-safe, path-free label (`"models folder scan"`, a model name).
    pub subject: String,
    pub state: JobState,
    /// `files`, `stages` or `bytes` (see [`JobKind::unit`]).
    pub progress_unit: String,
    pub progress_done: u64,
    pub progress_total: Option<u64>,
    /// True once a cancel request was accepted (drives cooperative cancel).
    pub cancel_accepted: bool,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Fixed, path-free message; `None` unless failed/interrupted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The parameters a resume needs. Serialized into the snapshot; every field
/// is a value the route already allow-listed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobSpec {
    Scan,
    Convert(ConvertJobSpec),
    Download(DownloadJobSpec),
}

/// The caller-fed download parameters: the expected digest and length
/// the store's verified finish will enforce.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DownloadJobSpec {
    /// The sha256 the finished blob must have (the store refuses
    /// anything else at finish and discards the partial).
    pub expected_sha256: String,
    /// The declared total length in bytes.
    pub expected_len_bytes: u64,
}

/// Conversion parameters, mirroring the synchronous convert route's request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertJobSpec {
    pub source: String,
    pub output_name: String,
    pub policy: Option<String>,
    pub format: Option<String>,
    pub group_size: Option<usize>,
    pub verify_digest: bool,
    /// Accept a conversion the fidelity gate held (`UNX-QA-12`); recorded in
    /// the lineage entry.
    #[serde(default)]
    pub accept_low_fidelity: bool,
    /// Optional caller-requested stricter threshold (0.0..=1.0); it can only
    /// tighten the registry gate.
    #[serde(default)]
    pub min_mean_cosine_similarity: Option<f64>,
}

/// One event on the shared stream. `seq` is monotonic for the process;
/// clients poll `GET /v1/nexus/jobs/events?since=<seq>`.
#[derive(Debug, Clone, Serialize)]
pub struct JobEvent {
    pub seq: u64,
    pub at: String,
    pub job_id: String,
    /// `queued`, `running`, `progress`, `cancel-requested`, `cancelled`,
    /// `completed`, `failed`, `interrupted`, `restored`, `resumed`.
    pub event: String,
    pub state: JobState,
    pub progress_done: u64,
    pub progress_total: Option<u64>,
}

struct RegistryEntry {
    record: JobRecord,
    spec: JobSpec,
    cancel: Arc<AtomicBool>,
    order: u64,
}

#[derive(Default)]
struct RegistryInner {
    jobs: BTreeMap<String, RegistryEntry>,
    order: VecDeque<String>,
}

/// Snapshot shape on disk (`0600`, atomic rename).
#[derive(Debug, Serialize, Deserialize)]
struct JobSnapshot {
    jobs: Vec<SnapshotEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotEntry {
    record: JobRecord,
    spec: JobSpec,
}

/// Registry of job records plus the shared event ring.
pub struct JobRegistry {
    inner: RwLock<RegistryInner>,
    events: RwLock<EventsRing>,
    snapshot_path: Option<PathBuf>,
    next_order: AtomicU64,
}

#[derive(Default)]
struct EventsRing {
    deque: VecDeque<JobEvent>,
    next_seq: u64,
}

fn utc_now() -> String {
    nexus_detect::record::utc_timestamp(SystemTime::now())
}

fn interrupted_event_name(state: JobState) -> &'static str {
    match state {
        JobState::Interrupted => "interrupted",
        _ => "restored",
    }
}

impl JobRegistry {
    /// Opens the registry, loading `snapshot_path` when given: non-terminal
    /// jobs come back as `interrupted` (never lost silently).
    pub fn new(snapshot_path: Option<PathBuf>) -> Self {
        let registry = Self {
            inner: RwLock::new(RegistryInner::default()),
            events: RwLock::new(EventsRing::default()),
            snapshot_path,
            next_order: AtomicU64::new(1),
        };
        if let Some(path) = &registry.snapshot_path {
            if let Ok(bytes) = fs::read(path) {
                if let Ok(snap) = serde_json::from_slice::<JobSnapshot>(&bytes) {
                    for entry in snap.jobs.into_iter().take(MAX_JOBS) {
                        let mut record = entry.record;
                        if !record.state.is_terminal() {
                            record.state = JobState::Interrupted;
                            record.error =
                                Some("the process restarted before this job finished; resume it".into());
                            record.updated_at = utc_now();
                        }
                        registry.emit_for(&record, interrupted_event_name(record.state));
                        let order = registry.next_order.fetch_add(1, Ordering::Relaxed);
                        let _ = registry.inner.write().map(|mut inner| {
                            inner.order.push_back(record.id.clone());
                            inner.jobs.insert(
                                record.id.clone(),
                                RegistryEntry {
                                    record,
                                    spec: entry.spec,
                                    cancel: Arc::new(AtomicBool::new(false)),
                                    order,
                                },
                            );
                        });
                    }
                }
            }
        }
        registry
    }

    fn emit_for(&self, record: &JobRecord, event: &str) {
        let mut ring = match self.events.write() {
            Ok(r) => r,
            Err(_) => return,
        };
        ring.next_seq += 1;
        let seq = ring.next_seq;
        ring.deque.push_back(JobEvent {
            seq,
            at: utc_now(),
            job_id: record.id.clone(),
            event: event.to_string(),
            state: record.state,
            progress_done: record.progress_done,
            progress_total: record.progress_total,
        });
        while ring.deque.len() > MAX_EVENTS {
            ring.deque.pop_front();
        }
    }

    fn persist(&self, inner: &RegistryInner) {
        let Some(path) = &self.snapshot_path else {
            return;
        };
        let mut entries: Vec<SnapshotEntry> = Vec::new();
        let mut finished: Vec<&RegistryEntry> = Vec::new();
        for id in &inner.order {
            if let Some(e) = inner.jobs.get(id) {
                if e.record.state.is_terminal() {
                    finished.push(e);
                } else {
                    entries.push(SnapshotEntry {
                        record: e.record.clone(),
                        spec: e.spec.clone(),
                    });
                }
            }
        }
        if finished.len() > SNAPSHOT_FINISHED {
            let cut = finished.len() - SNAPSHOT_FINISHED;
            finished.drain(..cut);
        }
        for e in finished {
            entries.push(SnapshotEntry {
                record: e.record.clone(),
                spec: e.spec.clone(),
            });
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&JobSnapshot { jobs: entries }) {
            write_snapshot_atomic(path, &bytes);
        }
    }

    /// Creates a queued job. Refuses when the registry is still full after
    /// pruning finished jobs.
    pub fn create(
        &self,
        kind: JobKind,
        subject: &str,
        spec: JobSpec,
    ) -> Result<JobRecord, &'static str> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "job registry is unavailable")?;
        // Prune finished jobs (oldest first) while over the cap.
        while inner.jobs.len() >= MAX_JOBS {
            let oldest_finished = inner
                .order
                .iter()
                .find(|id| {
                    inner
                        .jobs
                        .get(*id)
                        .map(|e| e.record.state.is_terminal())
                        .unwrap_or(false)
                })
                .cloned();
            match oldest_finished {
                Some(oldest) => {
                    inner.jobs.remove(&oldest);
                    inner.order.retain(|x| x != &oldest);
                }
                None => return Err("job registry is full; wait for jobs to finish"),
            }
        }
        let order = self.next_order.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_nanos() as u64) ^ ((d.as_nanos() >> 64) as u64))
            .unwrap_or(0);
        let id = format!("job_{nanos:012x}{order:012x}");
        let now = utc_now();
        let record = JobRecord {
            id: id.clone(),
            kind,
            subject: subject.chars().take(128).collect(),
            state: JobState::Queued,
            progress_unit: kind.unit().to_string(),
            progress_done: 0,
            progress_total: None,
            cancel_accepted: false,
            created_at: now.clone(),
            updated_at: now,
            finished_at: None,
            error: None,
        };
        inner.order.push_back(id.clone());
        inner.jobs.insert(
            id,
            RegistryEntry {
                record: record.clone(),
                spec,
                cancel: Arc::new(AtomicBool::new(false)),
                order,
            },
        );
        self.emit_for(&record, "queued");
        self.persist(&inner);
        Ok(record)
    }

    /// Applies one mutation and emits the event the closure names.
    fn mutate<F>(&self, id: &str, f: F) -> Result<JobRecord, &'static str>
    where
        F: FnOnce(&mut RegistryEntry) -> Option<String>,
    {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "job registry is unavailable")?;
        let entry = inner.jobs.get_mut(id).ok_or("no such job")?;
        match f(entry) {
            Some(event) => {
                entry.record.updated_at = utc_now();
                let record = entry.record.clone();
                drop(inner);
                self.emit_for(&record, &event);
                if record.state.is_terminal() {
                    if let Ok(inner) = self.inner.read() {
                        self.persist(&inner);
                    }
                }
                Ok(record)
            }
            None => Ok(entry.record.clone()),
        }
    }

    /// Marks a job running.
    pub fn set_running(&self, id: &str) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            if e.record.state.is_terminal() {
                return None;
            }
            e.record.state = JobState::Running;
            Some("running".into())
        })
    }

    /// Records progress. An event is emitted every [`PROGRESS_EVERY`] units
    /// and on completion, so the ring stays meaningful for long scans.
    pub fn progress(&self, id: &str, done: u64, total: Option<u64>) {
        let _ = self.mutate(id, |e| {
            if e.record.state.is_terminal() {
                return None;
            }
            e.record.progress_done = done;
            if total.is_some() {
                e.record.progress_total = total;
            }
            let emit = done % PROGRESS_EVERY == 0
                || e.record.kind == JobKind::Download
                || e.record.progress_total.map(|t| done >= t).unwrap_or(false);
            if emit {
                Some("progress".to_string())
            } else {
                None
            }
        });
    }

    /// Accepts a cancel request. Refused on terminal jobs: the caller gets a
    /// fixed refusal, never a state change (`CWE-20` shape).
    pub fn request_cancel(&self, id: &str) -> Result<JobRecord, &'static str> {
        match self.get(id) {
            Some(record) if record.state.is_terminal() => Err("this job already finished"),
            Some(_) => self.mutate(id, |e| {
                e.record.state = JobState::CancelRequested;
                e.record.cancel_accepted = true;
                e.cancel.store(true, Ordering::Relaxed);
                Some("cancel-requested".into())
            }),
            None => Err("no such job"),
        }
    }

    /// Reads the cooperative cancel flag (lock-free; workers poll this).
    pub fn is_cancelled(&self, id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|inner| {
                inner
                    .jobs
                    .get(id)
                    .map(|e| e.cancel.load(Ordering::Relaxed))
            })
            .unwrap_or(false)
    }

    /// Finishes a job as cancelled (the worker reached a cancel boundary).
    pub fn finish_cancelled(&self, id: &str) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            e.record.state = JobState::Cancelled;
            e.record.finished_at = Some(utc_now());
            Some("cancelled".into())
        })
    }

    /// Finishes a job as completed with final progress.
    pub fn finish_completed(
        &self,
        id: &str,
        done: u64,
        total: u64,
    ) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            e.record.state = JobState::Completed;
            e.record.progress_done = done;
            e.record.progress_total = Some(total);
            e.record.finished_at = Some(utc_now());
            Some("completed".into())
        })
    }

    /// Finishes a job as failed with a fixed, path-free message.
    pub fn finish_failed(&self, id: &str, message: &str) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            e.record.state = JobState::Failed;
            e.record.error = Some(message.to_string());
            e.record.finished_at = Some(utc_now());
            Some("failed".into())
        })
    }

    /// Resets a cancelled/failed/interrupted job to queued with its original
    /// spec, so the caller can run it again under the same id.
    pub fn resume(&self, id: &str) -> Result<JobSpec, &'static str> {
        let mut spec_out: Option<JobSpec> = None;
        let record = self.mutate(id, |e| {
            match e.record.state {
                JobState::Cancelled | JobState::Failed | JobState::Interrupted => {}
                _ => return None,
            }
            e.record.state = JobState::Queued;
            e.record.progress_done = 0;
            e.record.progress_total = None;
            e.record.cancel_accepted = false;
            e.record.error = None;
            e.record.finished_at = None;
            e.cancel.store(false, Ordering::Relaxed);
            spec_out = Some(e.spec.clone());
            Some("resumed".into())
        })?;
        match (record.state, spec_out) {
            (JobState::Queued, Some(spec)) => Ok(spec),
            _ => Err("completed or still-active jobs cannot be resumed"),
        }
    }

    /// The spec of one job, for callers that drive it externally: the
    /// download feed validates the digest against the spec before it
    /// appends a chunk.
    pub fn spec_of(&self, id: &str) -> Option<JobSpec> {
        self.inner
            .read()
            .expect("registry lock")
            .jobs
            .get(id)
            .map(|e| e.spec.clone())
    }

    /// The spec + cancel flag a runner needs for `id`.
    pub fn runner_handle(&self, id: &str) -> Option<(JobSpec, Arc<AtomicBool>)> {
        self.inner
            .read()
            .ok()?
            .jobs
            .get(id)
            .map(|e| (e.spec.clone(), Arc::clone(&e.cancel)))
    }

    /// One record.
    pub fn get(&self, id: &str) -> Option<JobRecord> {
        self.inner
            .read()
            .ok()?
            .jobs
            .get(id)
            .map(|e| e.record.clone())
    }

    /// All records, oldest first.
    pub fn list(&self) -> Vec<JobRecord> {
        self.inner
            .read()
            .map(|inner| {
                inner
                    .order
                    .iter()
                    .filter_map(|id| inner.jobs.get(id).map(|e| e.record.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// True while any conversion job is queued/running (one at a time).
    pub fn convert_active(&self) -> bool {
        self.inner.read().ok().is_some_and(|inner| {
            inner.jobs.values().any(|e| {
                matches!(e.spec, JobSpec::Convert(_))
                    && matches!(
                        e.record.state,
                        JobState::Queued | JobState::Running | JobState::CancelRequested
                    )
            })
        })
    }

    /// Events after `since`, optionally filtered to one job, at most
    /// [`MAX_EVENTS_PER_CALL`].
    pub fn events_since(&self, since: u64, job: Option<&str>) -> Vec<JobEvent> {
        self.events
            .read()
            .map(|ring| {
                ring.deque
                    .iter()
                    .filter(|e| e.seq > since && job.map(|j| e.job_id == j).unwrap_or(true))
                    .take(MAX_EVENTS_PER_CALL)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Highest sequence number handed out so far.
    pub fn last_seq(&self) -> u64 {
        self.events.read().map(|r| r.next_seq).unwrap_or(0)
    }
}

// -----------------------------------------------------------------------------
// Workers. Each runner is a tokio task: it flips the record through its
// stages, reports progress, honours the cancel flag at the stage boundaries
// that exist and never leaves a record in a non-terminal state.
// -----------------------------------------------------------------------------

/// Runs a scan job: a read-only, bounded scan over the approved models root
/// with real per-file progress and cooperative cancel (`scan_root_with`).
/// Progress and counts only - the report itself is never echoed (`CWE-200`).
pub async fn run_scan_job(state: Arc<crate::server::RuntimeAppState>, id: String) {
    let _ = state.jobs.set_running(&id);
    state.jobs.progress(&id, 0, None);
    let models_dir = state.models_dir.clone();
    let cancel = state
        .jobs
        .runner_handle(&id)
        .map(|(_, c)| c)
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let cancelled_during_scan = Arc::clone(&cancel);
    let progress_state = Arc::clone(&state);
    let progress_id = id.clone();
    let result = tokio::task::spawn_blocking(move || {
        let root = ApprovedRoot::new(&models_dir).map_err(|_| "models folder scan refused")?;
        let limits = Limits::default();
        scan_root_with(&root, &limits, &move |n: usize| {
            if cancelled_during_scan.load(Ordering::Relaxed) {
                return false;
            }
            if n as u64 % PROGRESS_EVERY == 0 {
                progress_state.jobs.progress(&progress_id, n as u64, None);
            }
            true
        })
        .map_err(|_| "the scan failed inside the approved root")
    })
    .await;

    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        return;
    }
    match result {
        Ok(Ok(report)) => {
            let total = report.files.len() as u64;
            state.jobs.progress(&id, total, Some(total));
            let _ = state.jobs.finish_completed(&id, total, total);
        }
        Ok(Err(_)) => {
            let _ = state.jobs.finish_failed(&id, "the scan failed inside the approved root");
        }
        Err(_) => {
            let _ = state.jobs.finish_failed(&id, "the scan worker stopped unexpectedly");
        }
    }
}

/// Runs a conversion job through the same compilation path (and the same
/// validation) as the synchronous `/nexus/models/convert` route. Cancel is
/// honoured at the stage boundaries that exist: a request that arrives before
/// the compile starts skips it, and a request that arrives during the compile
/// discards the output at the boundary instead of leaving it behind.
pub async fn run_convert_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    spec: ConvertJobSpec,
) {
    let _ = state.jobs.set_running(&id);
    state.jobs.progress(&id, 0, Some(2));

    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        return;
    }

    // The route validated these; re-validate here so the runner never trusts
    // a caller (`CWE-20`: defence in depth).
    let clean_out = match crate::server::validate_model_name(&spec.output_name) {
        Ok(v) => v,
        Err(_) => {
            let _ = state.jobs.finish_failed(&id, "the conversion output name was refused");
            return;
        }
    };
    if crate::server::validate_convert_source(&spec.source).is_err() {
        let _ = state.jobs.finish_failed(&id, "the conversion source was refused");
        return;
    }

    let policy = match spec.policy.as_deref() {
        Some(p) => match QuantPolicy::from_str(p) {
            Ok(v) => v,
            Err(_) => {
                let _ = state.jobs.finish_failed(&id, "the conversion policy was refused");
                return;
            }
        },
        None => QuantPolicy::TernaryHybrid,
    };
    let requested_fmt = match spec.format.as_deref() {
        Some(f) => match OutputContainerFormat::from_str(f) {
            Ok(v) => v,
            Err(_) => {
                let _ = state.jobs.finish_failed(&id, "the conversion format was refused");
                return;
            }
        },
        None => OutputContainerFormat::Auto,
    };
    let resolved_fmt = match requested_fmt {
        OutputContainerFormat::Auto => {
            if spec.output_name.trim().to_ascii_lowercase().ends_with(".nxm") {
                OutputContainerFormat::NxmV2
            } else {
                OutputContainerFormat::NexusV1
            }
        }
        explicit => explicit,
    };
    let ext = match resolved_fmt {
        OutputContainerFormat::NxmV2 => "nxm",
        _ => "nexus",
    };
    if !state.models_dir.exists() && fs::create_dir_all(&state.models_dir).is_err() {
        let _ = state.jobs.finish_failed(&id, "the models folder could not be opened");
        return;
    }
    let output_path = state.models_dir.join(format!("{clean_out}.{ext}"));
    let group_size = spec.group_size.unwrap_or(128).clamp(1, 4096);
    let opts = CompileOptions {
        policy,
        group_size,
        verify_digest: spec.verify_digest,
    };

    let source = {
        let p = std::path::Path::new(&spec.source);
        if !p.is_absolute() && !p.exists() && state.models_dir.join(p).is_file() {
            state.models_dir.join(p).to_string_lossy().into_owned()
        } else {
            spec.source.clone()
        }
    };
    let models_dir = state.models_dir.clone();
    let job_id = id.clone();
    // `UNX-CMP-11`: the lineage entry and fidelity report are recorded in the
    // same task as the conversion; no conversion finishes without both.
    let accept_low_fidelity = spec.accept_low_fidelity;
    let requested_min = spec.min_mean_cosine_similarity;
    let output_path_bg = output_path.clone();
    let result = tokio::task::spawn_blocking(move || {
        let manifest = compile_auto_format(&source, None, &output_path_bg, &opts, resolved_fmt)?;
        let mut entry = crate::conversion_lineage::build_entry(
            std::path::Path::new(&source),
            &output_path_bg,
            &manifest,
            resolved_fmt,
            &opts,
            Some(job_id),
        )
        .map_err(|e| RuntimeError::Format(format!("the lineage entry could not be built: {e}")))?;
        // `UNX-QA-12`: the gate decides before the lineage is written - a
        // hold without acceptance removes the output and fails the job.
        let gate = crate::fidelity_gate::evaluate(
            &manifest.source.quant_policy,
            entry.fidelity.mean_cosine_similarity,
            requested_min,
        )
        .map_err(RuntimeError::Format)?;
        entry.fidelity_gate = Some(match gate.verdict.as_str() {
            "hold" if accept_low_fidelity => crate::fidelity_gate::FidelityGateRecord {
                verdict: "hold-accepted".to_string(),
                basis: gate.basis,
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: true,
            },
            "hold" => {
                return Err(RuntimeError::Format(
                    gate.reason.unwrap_or_else(|| "the fidelity gate held the conversion".to_string()),
                ));
            }
            other => crate::fidelity_gate::FidelityGateRecord {
                verdict: other.to_string(),
                basis: gate.basis,
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: false,
            },
        });
        crate::conversion_lineage::append_lineage(&models_dir, &entry)
            .map_err(|e| RuntimeError::Format(format!("the lineage ledger could not be written: {e}")))?;
        Ok(manifest)
    })
    .await;

    if state.jobs.is_cancelled(&id) {
        let _ = fs::remove_file(&output_path);
        let _ = state.jobs.finish_cancelled(&id);
        return;
    }
    match result {
        Ok(Ok(_manifest)) => {
            state.jobs.progress(&id, 1, Some(2));
            // Invalidate any cached engine under the same name so reloads
            // pick up the fresh file (same behavior as the sync route).
            state.engines.write().await.remove(&clean_out);
            state.jobs.progress(&id, 2, Some(2));
            let _ = state.jobs.finish_completed(&id, 2, 2);
        }
        Ok(Err(lineage_err)) => {
            let _ = fs::remove_file(&output_path);
            let detail = match lineage_err {
                RuntimeError::Format(msg) if msg.contains("lineage") || msg.contains("fidelity") => msg,
                _ => "the conversion failed; no output was kept".to_string(),
            };
            let _ = state.jobs.finish_failed(&id, &detail);
        }
        Err(_) => {
            let _ = fs::remove_file(&output_path);
            let _ = state
                .jobs
                .finish_failed(&id, "the conversion worker stopped unexpectedly");
        }
    }
}

/// Atomic, owner-only snapshot write (`CWE-377`, NIST AC-3); a failure is
/// memory-only by design.
fn write_snapshot_atomic(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let result = (|| {
        #[cfg(unix)]
        let opts = {
            use std::os::unix::fs::OpenOptionsExt;
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true).mode(0o600);
            o
        };
        #[cfg(not(unix))]
        let opts = {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            o
        };
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
}
