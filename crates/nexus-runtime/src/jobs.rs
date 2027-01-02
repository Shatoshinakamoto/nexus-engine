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

// `UNX-RUN-27`: the production job runner is defined in
// `production_job.rs` and re-exported here so the shared dispatch
// (`spawn_job_runner`, `on_job_terminal`) calls it through one path.
pub use crate::production_job::run_production_job;

/// Most job records kept at once (`CWE-400`).
pub const MAX_QUEUE_DEVICES: usize = 16;
/// Most devices one registry schedules (`CWE-400`).
pub const MAX_ARRAY_ITEMS: usize = 64;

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
    /// A preview render (`UNX-RUN-08`): a small sample of a job's output.
    /// The queue, the scheduling and the record are real; the render
    /// itself refuses honestly until a backend serves it (`UNX-D6`).
    Preview,
    /// A job array (`UNX-RUN-08`): one parent record driving N child
    /// jobs, each reported individually; the parent completes when all
    /// children are terminal.
    Array,
    /// An image generation or edit job (`UNX-API-08`): long work that
    /// reports progress and can be cancelled on the `UNX-RUN-08` queue.
    /// The render refuses honestly until a backend serves it (`UNX-D6`).
    Image,
    /// A video generation job (`UNX-API-09`): long work on the same
    /// queue; the completed artifact is a digest-keyed file handle with
    /// its generation record (`UNX-SEC-08`); the render refuses
    /// honestly until a backend serves it (`UNX-D6`).
    Video,
    /// An audio generation job (`UNX-API-09`): the text-to-audio twin.
    AudioGen,
    /// A production job: train (`UNX-RUN-27`). Runs under the supervisor
    /// with the `UNX-SR-24` isolation and bounds rules.
    Train,
    /// A production job: fine-tune (`UNX-RUN-27`).
    FineTune,
    /// A production job: merge (`UNX-RUN-27`).
    Merge,
    /// A production job: quantise (`UNX-RUN-27`).
    #[serde(rename = "quantise", alias = "quantize")]
    Quantize,
    /// An embedding job (`UNX-RUN-14` automatic attach, `UNX-RUN-26` re-index): the runtime's own embedder embeds
    /// the stored document chunks and memories that have no vector; a changed embedder re-embeds everything.
    Embed,
}

impl JobKind {
    /// Progress unit label for records of this kind.
    pub fn unit(self) -> &'static str {
        match self {
            JobKind::Scan => "files",
            JobKind::Convert => "stages",
            JobKind::Download => "bytes",
            JobKind::Preview => "stages",
            JobKind::Array => "jobs",
            JobKind::Image => "renders",
            JobKind::Video => "renders",
            JobKind::AudioGen => "renders",
            JobKind::Train => "stages",
            JobKind::FineTune => "stages",
            JobKind::Merge => "stages",
            JobKind::Quantize => "stages",
            JobKind::Embed => "texts",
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
        matches!(
            self,
            JobState::Cancelled | JobState::Completed | JobState::Failed
        )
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
    /// The child job ids, for arrays (`UNX-RUN-08`); each child is a real
    /// job record reported individually.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<String>,
    /// The parent array id, for children.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The device lease the job wants (`cpu` or `gpu:<n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// The stored output a completed render produced (`out_...`, served at
    /// `GET /v1/nexus/production/outputs/<id>`). Added 2026-12-07 when image
    /// and preview jobs began rendering through the native backends
    /// (`UNX-API-08`, `UNX-RUN-08`); absent on every other job and on older
    /// snapshots (`serde(default)` keeps them readable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_id: Option<String>,
    /// LTX-E14: the assistant turn that asked for this job; absent on every other job and on older snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<TurnTag>,
}

/// Which request of which assistant turn made a job (LTX-E14, `media_turn.rs`). It is stored with the record, so a
/// retry after a restart still finds the first job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnTag {
    /// The turn's id, chosen by the client.
    pub turn: String,
    /// The request's id inside the turn (the assistant's tool-call id).
    pub key: String,
    /// The job's number in the turn, from 1.
    pub number: u32,
    /// SHA-256 of the whole request: a second request with the same key must be the same request.
    pub input_sha256: String,
}

/// Most jobs one assistant turn may queue (CWE-400): a chat that loops cannot fill the queue.
pub const MAX_TURN_JOBS: u32 = 12;
/// Refusal of [`JobRegistry::create_in_turn`]: the turn has [`MAX_TURN_JOBS`] jobs.
pub const TURN_FULL: &str = "turn-full:12 jobs are queued for this message already";
/// Refusal of [`JobRegistry::create_in_turn`]: the key belongs to another request.
pub const TURN_KEY_REUSED: &str =
    "key-used-for-another-request:send a new key for a changed request";

#[allow(clippy::large_enum_variant)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// The parameters a resume needs. Serialized into the snapshot; every field
/// is a value the route already allow-listed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobSpec {
    Scan,
    Convert(ConvertJobSpec),
    Download(DownloadJobSpec),
    Preview(PreviewJobSpec),
    Array,
    Image(ImageJobSpec),
    Video(VideoJobSpec),
    AudioGen(AudioJobSpec),
    /// A production job (`UNX-RUN-27`): train, fine-tune, merge, quantise or
    /// convert, run by a production backend under the supervisor with the
    /// `UNX-SR-24` isolation and bounds rules; resume strictly from
    /// `.safetensors` state this install wrote (`UNX-D18`).
    Production(crate::production_job::ProductionJobSpec),
    /// An embedding / re-index job (`UNX-RUN-14`, `UNX-RUN-26`).
    Embed(EmbedJobSpec),
}

/// Embedding job parameters (`UNX-RUN-14`, `UNX-RUN-26`): both values were allow-listed by the route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedJobSpec {
    /// The embedding model (a validated model name in the models folder).
    pub model: String,
    /// `documents`, `memories` or `all`.
    pub scope: String,
}

/// Texts embedded per batch: progress and cancel are checked between batches.
pub const EMBED_JOB_BATCH: usize = 16;

/// Runs an embedding job (`UNX-RUN-14` automatic attach, `UNX-RUN-26` re-index).
///
/// Loads the embedder, records its embedding space on the index (a different space drops every vector so all texts
/// are re-embedded - the visible rebuild), then embeds the pending texts in batches, reporting progress per text and
/// honouring a cancel between batches. Vectors are attached only while the index is still in the job's space.
///
/// Security: the model name was validated by the route (CWE-22); every batch is bounded (`EMBED_JOB_BATCH`,
/// CWE-400); errors are recorded as fixed text without paths (CWE-209).
pub async fn run_embed_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    spec: EmbedJobSpec,
) {
    let _ = state.jobs.set_running(&id);
    let fail = |state: &Arc<crate::server::RuntimeAppState>, id: &str, why: &str| {
        let _ = state.jobs.finish_failed(id, why);
        on_job_terminal(state, id, false);
    };
    let engine = match state.get_or_load_engine(&spec.model).await {
        Ok(e) => e,
        Err(_) => return fail(&state, &id, "the embedding model could not be loaded"),
    };
    let space = crate::embed_rerank::embedding_space(&engine, "passage");
    // A different space drops every vector here (the route already told the caller it is a re-index).
    let total = {
        let mut ix = state.documents.write().await;
        let _dropped = ix.begin_space(space.clone());
        ix.pending(&spec.scope, crate::documents::MAX_VECTORS).len()
    };
    state.jobs.progress(&id, 0, Some(total as u64));
    let mut done = 0usize;
    loop {
        if state.jobs.is_cancelled(&id) {
            let _ = state.jobs.finish_cancelled(&id);
            on_job_terminal(&state, &id, false);
            return;
        }
        let batch = state
            .documents
            .read()
            .await
            .pending(&spec.scope, EMBED_JOB_BATCH);
        if batch.is_empty() {
            break;
        }
        let texts: Vec<String> = batch.iter().map(|p| p.text.clone()).collect();
        let eng = Arc::clone(&engine);
        let embedded = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
            crate::embed_rerank::mean_pool_embed(&eng, &refs, "passage")
        })
        .await;
        let embedded = match embedded {
            Ok(Ok(v)) if v.len() == batch.len() => v,
            _ => return fail(&state, &id, "the embedder failed on a batch"),
        };
        {
            let mut ix = state.documents.write().await;
            for (item, e) in batch.iter().zip(embedded) {
                if let Err(why) = ix.attach_in_space(&space, item, e.vector) {
                    drop(ix);
                    return fail(&state, &id, &format!("attach refused: {why}"));
                }
            }
        }
        done += batch.len();
        state
            .jobs
            .progress(&id, done as u64, Some(total.max(done) as u64));
    }
    let _ = state
        .jobs
        .finish_completed(&id, done as u64, total.max(done) as u64);
    on_job_terminal(&state, &id, true);
}

/// Video generation parameters (`UNX-API-09`): the same bounded fields
/// the `UNX-RUN-10` contract validates, carried on the job record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoJobSpec {
    /// The declared task id (`text-to-video`, `image-to-video`,
    /// `image-text-to-video`).
    pub task: String,
    /// The prompt (display-safe).
    pub prompt: String,
    /// The negative prompt.
    #[serde(default)]
    pub negative_prompt: Option<String>,
    /// Width in pixels (multiple of 64).
    #[serde(default)]
    pub width: Option<u32>,
    /// Height in pixels (multiple of 64).
    #[serde(default)]
    pub height: Option<u32>,
    /// Frame count (4..=1024).
    #[serde(default)]
    pub frames: Option<u32>,
    /// Frame rate (1.0..=30.0).
    #[serde(default)]
    pub fps: Option<f64>,
    /// The motion amount (0..=255).
    #[serde(default)]
    pub motion_bucket_id: Option<u32>,
    /// The noise augmentation strength (0.0..=1.0).
    #[serde(default)]
    pub noise_aug_strength: Option<f64>,
    /// Denoising steps (1..=150).
    #[serde(default)]
    pub steps: Option<u32>,
    /// The classifier-free-guidance scale.
    #[serde(default)]
    pub cfg_scale: Option<f64>,
    /// The seed (the `UNX-QA-05` reproducibility input).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Display-safe model name.
    #[serde(default)]
    pub model: Option<String>,
    /// Digest-keyed init image handle (`UNX-API-14`).
    #[serde(default)]
    pub init_image_handle: Option<String>,
    /// The device lease the render wants (`cpu` or `gpu:<n>`).
    #[serde(default = "default_image_device")]
    pub device: String,
}

/// Audio generation parameters (`UNX-API-09`): the text-to-audio twin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioJobSpec {
    /// The declared task id (`text-to-audio`).
    pub task: String,
    /// The prompt (display-safe).
    pub prompt: String,
    /// Duration in seconds (0.5..=30.0).
    #[serde(default)]
    pub duration_secs: Option<f64>,
    /// Temperature (0.0..=2.0).
    #[serde(default)]
    pub temperature: Option<f64>,
    /// Top-k (1..=500).
    #[serde(default)]
    pub top_k: Option<u32>,
    /// The classifier-free-guidance scale.
    #[serde(default)]
    pub cfg_scale: Option<f64>,
    /// The seed.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Display-safe model name.
    #[serde(default)]
    pub model: Option<String>,
    /// The device lease the render wants (`cpu` or `gpu:<n>`).
    #[serde(default = "default_image_device")]
    pub device: String,
}

/// Image generation / edit parameters (`UNX-API-08`): the same bounded
/// fields the `UNX-RUN-09` contract validates, carried on the job
/// record so the work is queueable, cancellable and inspectable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageJobSpec {
    /// The declared task id (`text-to-image`, `image-to-image`,
    /// `instruction-editing`, `image-adapters`).
    pub task: String,
    /// The prompt (display-safe).
    pub prompt: String,
    /// The negative prompt.
    #[serde(default)]
    pub negative_prompt: Option<String>,
    /// Width in pixels (multiple of 64).
    #[serde(default)]
    pub width: Option<u32>,
    /// Height in pixels (multiple of 64).
    #[serde(default)]
    pub height: Option<u32>,
    /// Sampler steps (1..=150).
    #[serde(default)]
    pub steps: Option<u32>,
    /// The classifier-free-guidance scale.
    #[serde(default)]
    pub cfg_scale: Option<f64>,
    /// The seed (the `UNX-QA-05` reproducibility input).
    #[serde(default)]
    pub seed: Option<u64>,
    /// The sampler name (the A1111-compatible set).
    #[serde(default)]
    pub sampler_name: Option<String>,
    /// The denoising strength, image-to-image only.
    #[serde(default)]
    pub denoising_strength: Option<f64>,
    /// Display-safe base model name.
    #[serde(default)]
    pub model: Option<String>,
    /// The device lease the render wants (`cpu` or `gpu:<n>`).
    #[serde(default = "default_image_device")]
    pub device: String,
    /// LTX-E12: LoRA adapters to merge, as (name, weight). Checked again by the picture backend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adapters: Vec<(String, f64)>,
    /// LTX-E14: the picture an edit starts from; `None` for text-to-image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PictureSource>,
    /// LTX-E12: picture guidance of an instruction edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_cfg_scale: Option<f64>,
    /// LTX-E14: the engine this job was queued for (`image_produce::Backend::name`). When another engine would serve
    /// it by the time it runs, the job is refused by name: the person agreed to this engine and its licence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
}

/// Where the starting picture of a queued edit comes from (LTX-E14). Only pictures this product made: an outside
/// picture can show a real person and needs a consent record, which a job does not carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PictureSource {
    /// A stored output (`out_...`).
    Output(String),
    /// The output another job will make. The edit waits for it.
    Job(String),
}

impl ImageJobSpec {
    /// The spec as a request for the picture backend, with `init` as its starting picture.
    pub fn request(
        &self,
        init: Option<crate::image_produce::InitSource>,
    ) -> crate::image_produce::ImageRequest {
        let edit = self.task == "instruction-editing";
        crate::image_produce::ImageRequest {
            prompt: self.prompt.clone(),
            width: self.width.unwrap_or(512),
            height: self.height.unwrap_or(512),
            steps: self.steps,
            seed: self.seed,
            consent_id: None,
            init,
            // 0.6 is the default of `POST /v1/nexus/image/generate`; text-to-image does not read it.
            strength: self.denoising_strength.unwrap_or(0.6),
            negative: self.negative_prompt.clone(),
            guidance: self.cfg_scale,
            sampler: self.sampler_name.clone(),
            // Full render: tiny-VAE preview decode (OGEC-14) is SD-Turbo only.
            preview: false,
            instruct: edit.then(|| {
                self.image_cfg_scale
                    .unwrap_or(crate::image_instruct_edit::DEFAULT_IMAGE_GUIDANCE)
            }),
            adapters: self.adapters.clone(),
            engine: self.engine.clone(),
        }
    }
}

fn default_image_device() -> String {
    "cpu".to_string()
}

/// Preview parameters (`UNX-RUN-08`): what to sample and on which device.
/// Every field is validated before a record is created.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviewJobSpec {
    /// The model or artifact name to preview (display-safe).
    pub source: String,
    /// `image` | `audio` | `text`.
    pub preview_kind: String,
    /// The device lease the preview wants (`cpu` or `gpu:<n>`).
    pub device: String,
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

#[allow(dead_code)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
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
    /// Per-device scheduling state (`UNX-RUN-08`): the lease width and
    /// the FIFO queues of jobs waiting for a slot.
    device_queues: BTreeMap<String, DeviceQueue>,
}

/// One device's scheduling state (`UNX-RUN-08`).
#[derive(Debug, Default)]
struct DeviceQueue {
    /// How many jobs may run on the device at once (1..=8).
    max_concurrent: usize,
    /// Job ids currently holding a lease slot.
    active: Vec<String>,
    /// Job ids waiting for a slot, FIFO by creation order.
    queued: VecDeque<String>,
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
                            record.error = Some(
                                "the process restarted before this job finished; resume it".into(),
                            );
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
        self.create_locked(&mut inner, kind, subject, spec, None)
    }

    /// Creates a job for one request of an assistant turn, or returns the job this request made before (LTX-E14).
    ///
    /// * `turn`, `key` - the caller-checked ids of the turn and of the request in it.
    /// * `input_sha256` - digest of the whole request.
    ///
    /// Returns the record and whether it is new.
    ///
    /// # Errors
    /// [`TURN_KEY_REUSED`] when the key made another job before, [`TURN_FULL`] at the cap, or a registry refusal.
    ///
    /// # Security
    /// CWE-362: look-up, numbering and creation happen under one write lock, so two copies of a retried request can
    /// never both create a job. CWE-400: at most [`MAX_TURN_JOBS`] per turn.
    pub fn create_in_turn(
        &self,
        turn: &str,
        key: &str,
        input_sha256: &str,
        kind: JobKind,
        subject: &str,
        spec: JobSpec,
    ) -> Result<(JobRecord, bool), &'static str> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "job registry is unavailable")?;
        let mut last = 0;
        for record in inner.jobs.values().map(|e| &e.record) {
            let Some(tag) = record.turn.as_ref().filter(|t| t.turn == turn) else {
                continue;
            };
            if tag.key == key {
                return if tag.input_sha256 == input_sha256 {
                    Ok((record.clone(), false))
                } else {
                    Err(TURN_KEY_REUSED)
                };
            }
            last = last.max(tag.number);
        }
        // The highest number, not the count: finished jobs may have been pruned, and a number is never given twice.
        if last >= MAX_TURN_JOBS {
            return Err(TURN_FULL);
        }
        let tag = TurnTag {
            turn: turn.to_string(),
            key: key.to_string(),
            number: last + 1,
            input_sha256: input_sha256.to_string(),
        };
        self.create_locked(&mut inner, kind, subject, spec, Some(tag))
            .map(|r| (r, true))
    }

    /// The jobs of one assistant turn, by number.
    pub fn turn_jobs(&self, turn: &str) -> Vec<JobRecord> {
        let mut jobs: Vec<JobRecord> = self
            .list()
            .into_iter()
            .filter(|r| r.turn.as_ref().is_some_and(|t| t.turn == turn))
            .collect();
        jobs.sort_by_key(|r| r.turn.as_ref().map(|t| t.number));
        jobs
    }

    /// The shared part of [`Self::create`] and [`Self::create_in_turn`]; the caller holds the write lock.
    fn create_locked(
        &self,
        inner: &mut RegistryInner,
        kind: JobKind,
        subject: &str,
        spec: JobSpec,
        turn: Option<TurnTag>,
    ) -> Result<JobRecord, &'static str> {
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
            progress_total: if kind == JobKind::Image {
                Some(3)
            } else {
                None
            },
            cancel_accepted: false,
            created_at: now.clone(),
            updated_at: now,
            finished_at: None,
            error: None,
            children: Vec::new(),
            parent: None,
            device: None,
            output_id: None,
            turn,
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
        self.persist(inner);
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
            let emit = done.is_multiple_of(PROGRESS_EVERY)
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
        let mut drained_from_queue = false;
        {
            let mut inner = self
                .inner
                .write()
                .map_err(|_| "job registry is unavailable")?;
            match inner.jobs.get(id) {
                Some(e) if e.record.state.is_terminal() => {
                    return Err("this job already finished");
                }
                None => return Err("no such job"),
                Some(_) => {}
            }
            for queue in inner.device_queues.values_mut() {
                let before = queue.queued.len();
                queue.queued.retain(|x| x != id);
                if queue.queued.len() < before {
                    drained_from_queue = true;
                }
            }
        }
        if drained_from_queue {
            self.mutate(id, |e| {
                e.record.state = JobState::Cancelled;
                e.record.cancel_accepted = true;
                e.record.finished_at = Some(utc_now());
                e.cancel.store(true, Ordering::Relaxed);
                Some("cancelled".into())
            })
        } else {
            self.mutate(id, |e| {
                e.record.state = JobState::CancelRequested;
                e.record.cancel_accepted = true;
                e.cancel.store(true, Ordering::Relaxed);
                Some("cancel-requested".into())
            })
        }
    }

    /// Reads the cooperative cancel flag (lock-free; workers poll this).
    pub fn is_cancelled(&self, id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|inner| inner.jobs.get(id).map(|e| e.cancel.load(Ordering::Relaxed)))
            .unwrap_or(false)
    }

    /// Finishes a job as cancelled (the worker reached a cancel boundary).
    /// Sticky: once a job reaches a terminal state, it cannot be overwritten (`NXH-W7-11`).
    pub fn finish_cancelled(&self, id: &str) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            if e.record.state.is_terminal() {
                return None;
            }
            e.record.state = JobState::Cancelled;
            e.record.finished_at = Some(utc_now());
            e.cancel.store(true, Ordering::Relaxed);
            Some("cancelled".into())
        })
    }

    /// Finishes a job as completed with final progress.
    /// Sticky: once a job reaches a terminal state, it cannot be overwritten (`NXH-W7-11`).
    pub fn finish_completed(
        &self,
        id: &str,
        done: u64,
        total: u64,
    ) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            if e.record.state.is_terminal() {
                return None;
            }
            e.record.state = JobState::Completed;
            e.record.progress_done = done;
            e.record.progress_total = Some(total);
            e.record.finished_at = Some(utc_now());
            Some("completed".into())
        })
    }

    /// Finishes a render job as completed and records the stored output it
    /// produced. SECURITY: `output_id` is the registry's own `out_` id, never a
    /// path (CWE-22); it is cut to 64 characters before it is kept.
    /// Sticky: once a job reaches a terminal state, it cannot be overwritten (`NXH-W7-11`).
    pub fn finish_completed_with_output(
        &self,
        id: &str,
        done: u64,
        total: u64,
        output_id: &str,
    ) -> Result<JobRecord, &'static str> {
        let output: String = output_id.chars().take(64).collect();
        self.mutate(id, |e| {
            if e.record.state.is_terminal() {
                return None;
            }
            e.record.state = JobState::Completed;
            e.record.progress_done = done;
            e.record.progress_total = Some(total);
            e.record.finished_at = Some(utc_now());
            e.record.output_id = Some(output.clone());
            Some("completed".into())
        })
    }

    /// Finishes a job as failed with a fixed, path-free message.
    /// Sticky: once a job reaches a terminal state, it cannot be overwritten (`NXH-W7-11`).
    pub fn finish_failed(&self, id: &str, message: &str) -> Result<JobRecord, &'static str> {
        self.mutate(id, |e| {
            if e.record.state.is_terminal() {
                return None;
            }
            e.record.state = JobState::Failed;
            e.record.error = Some(message.to_string());
            e.record.finished_at = Some(utc_now());
            e.cancel.store(true, Ordering::Relaxed);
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

    // ------------------------------------------------------------------
    // `UNX-RUN-08`: the device queue and the job arrays.
    // ------------------------------------------------------------------

    /// Sets one device's lease width (1..=8; default 1). The device
    /// label is the caller-validated `cpu`/`gpu:<n>` form.
    pub fn set_queue_policy(
        &self,
        device: &str,
        max_concurrent: usize,
    ) -> Result<(), &'static str> {
        if device.is_empty() || device.len() > 64 {
            return Err("device label is empty or longer than 64 characters");
        }
        if !(1..=8).contains(&max_concurrent) {
            return Err("max_concurrent must be 1..=8");
        }
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "job registry is unavailable")?;
        if inner.device_queues.len() >= MAX_QUEUE_DEVICES
            && !inner.device_queues.contains_key(device)
        {
            return Err("device queue cap hit; wait for jobs to finish");
        }
        inner
            .device_queues
            .entry(device.to_string())
            .or_default()
            .max_concurrent = max_concurrent;
        Ok(())
    }

    /// Tries to acquire a lease slot for `id` on `device`. `Ok(true)` =
    /// run now (the slot is held); `Ok(false)` = queued FIFO on the
    /// device, the caller leaves the job queued; `Err` = named refusal.
    /// The record's `device` field is set from this call.
    pub fn acquire(&self, id: &str, device: &str) -> Result<bool, &'static str> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "job registry is unavailable")?;
        let queue = inner.device_queues.entry(device.to_string()).or_default();
        if queue.max_concurrent == 0 {
            queue.max_concurrent = 1;
        }
        let held = queue.active.len() < queue.max_concurrent;
        if held {
            queue.active.push(id.to_string());
        } else {
            queue.queued.push_back(id.to_string());
        }
        if let Some(e) = inner.jobs.get_mut(id) {
            e.record.device = Some(device.to_string());
            let record = e.record.clone();
            drop(inner);
            if held {
                self.emit_for(&record, "running");
            }
        }
        Ok(held)
    }

    /// Releases `id`'s lease slot (the job went terminal) and promotes
    /// the next queued job on that device (FIFO). Returns the promoted
    /// job id, if any - the caller spawns its runner.
    pub fn release_and_promote(&self, id: &str) -> Option<String> {
        let mut inner = self.inner.write().ok()?;
        let device = inner.jobs.get(id)?.record.device.clone()?;
        let queue = inner.device_queues.get_mut(&device)?;
        queue.active.retain(|x| x != id);
        let promoted = queue.queued.pop_front()?;
        if !queue.active.iter().any(|x| x == &promoted) {
            queue.active.push(promoted.clone());
        }
        Some(promoted)
    }

    /// The queued ids waiting on one device (the desktop renders the
    /// queue from this).
    pub fn queued_on(&self, device: &str) -> Vec<String> {
        self.inner
            .read()
            .ok()
            .and_then(|inner| {
                inner
                    .device_queues
                    .get(device)
                    .map(|q| q.queued.iter().cloned().collect())
            })
            .unwrap_or_default()
    }

    /// Creates one child of an array parent (`UNX-RUN-08`): the child is
    /// a real job record (individually queryable and cancellable) and
    /// the parent's total grows by one.
    pub fn create_child(
        &self,
        parent_id: &str,
        kind: JobKind,
        subject: &str,
        spec: JobSpec,
    ) -> Result<JobRecord, &'static str> {
        let mut child = self.create(kind, subject, spec)?;
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "job registry is unavailable")?;
        if !inner.jobs.contains_key(parent_id) {
            return Err("array parent vanished");
        }
        if let Some(child_entry) = inner.jobs.get_mut(&child.id) {
            child_entry.record.parent = Some(parent_id.to_string());
            child.parent = Some(parent_id.to_string());
        }
        let Some(parent) = inner.jobs.get_mut(parent_id) else {
            return Err("array parent vanished");
        };
        parent.record.children.push(child.id.clone());
        parent.record.progress_total = Some(parent.record.children.len() as u64);
        let record = parent.record.clone();
        drop(inner);
        self.emit_for(&record, "progress");
        let inner = self
            .inner
            .read()
            .map_err(|_| "job registry is unavailable")?;
        self.persist(&inner);
        Ok(child)
    }

    /// Records one child going terminal and finishes the parent when all
    /// children are terminal: completed when every child completed,
    /// failed (with the count) otherwise, cancelled when the parent was
    /// cancel-requested. Returns the parent record when it just went
    /// terminal.
    pub fn record_child_terminal(
        &self,
        parent_id: &str,
        _child_id: &str,
        child_ok: bool,
    ) -> Option<JobRecord> {
        let mut inner = self.inner.write().ok()?;
        let (child_ids, progress_done, prior_error) = {
            let parent_entry = inner.jobs.get_mut(parent_id)?;
            parent_entry.record.progress_done += 1;
            if !child_ok && parent_entry.record.error.is_none() {
                parent_entry.record.error = Some(
                    "one or more child jobs failed; each child carries its own reason".to_string(),
                );
            }
            (
                parent_entry.record.children.clone(),
                parent_entry.record.progress_done,
                parent_entry.record.error.is_some(),
            )
        };
        let all_terminal = progress_done >= child_ids.len() as u64
            || child_ids.iter().all(|cid| {
                inner
                    .jobs
                    .get(cid)
                    .map(|e| e.record.state.is_terminal())
                    .unwrap_or(true)
            });
        if !all_terminal {
            let record = inner.jobs.get(parent_id)?.record.clone();
            drop(inner);
            self.emit_for(&record, "progress");
            return None;
        }
        let any_failed = !child_ok
            || prior_error
            || child_ids.iter().any(|cid| {
                matches!(
                    inner.jobs.get(cid).map(|e| e.record.state),
                    Some(JobState::Failed | JobState::Cancelled)
                )
            });
        let parent_entry = inner.jobs.get_mut(parent_id)?;
        let parent = &mut parent_entry.record;
        parent.state = if parent.cancel_accepted {
            JobState::Cancelled
        } else if !any_failed {
            JobState::Completed
        } else {
            JobState::Failed
        };
        if parent.state == JobState::Failed {
            parent.error = Some(
                "one or more child jobs failed; each child carries its own reason".to_string(),
            );
        }
        parent.finished_at = Some(utc_now());
        parent.updated_at = parent.finished_at.clone().unwrap_or_default();
        let record = parent.clone();
        let parent_id_owned = parent.id.clone();
        drop(inner);
        let event = match record.state {
            JobState::Completed => "completed",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
            _ => "progress",
        };
        self.emit_for(&record, event);
        if let Ok(inner) = self.inner.read() {
            self.persist(&inner);
        }
        let _ = parent_id_owned;
        Some(record)
    }

    /// The child ids of an array parent (for the cancel cascade).
    pub fn children_of(&self, parent_id: &str) -> Vec<String> {
        self.inner
            .read()
            .ok()
            .and_then(|inner| inner.jobs.get(parent_id).map(|e| e.record.children.clone()))
            .unwrap_or_default()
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
            if (n as u64).is_multiple_of(PROGRESS_EVERY) {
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
            let _ = state
                .jobs
                .finish_failed(&id, "the scan failed inside the approved root");
        }
        Err(_) => {
            let _ = state
                .jobs
                .finish_failed(&id, "the scan worker stopped unexpectedly");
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
        on_job_terminal(&state, &id, false);
        return;
    }

    // The route validated these; re-validate here so the runner never trusts
    // a caller (`CWE-20`: defence in depth).
    let clean_out = match crate::server::validate_model_name(&spec.output_name) {
        Ok(v) => v,
        Err(_) => {
            let _ = state
                .jobs
                .finish_failed(&id, "the conversion output name was refused");
            on_job_terminal(&state, &id, false);
            return;
        }
    };
    if crate::server::validate_convert_source(&spec.source).is_err() {
        let _ = state
            .jobs
            .finish_failed(&id, "the conversion source was refused");
        on_job_terminal(&state, &id, false);
        return;
    }

    let policy = match spec.policy.as_deref() {
        Some(p) => match QuantPolicy::from_str(p) {
            Ok(v) => v,
            Err(_) => {
                let _ = state
                    .jobs
                    .finish_failed(&id, "the conversion policy was refused");
                on_job_terminal(&state, &id, false);
                return;
            }
        },
        // The same default as `nexus-ollama compile`: a ternary policy must be asked for by name.
        None => QuantPolicy::Q8_0,
    };
    // `.dbrt` output (desktop Convert, 2026-12-07): compiled like `.nexus`, then packed (convert_repack.rs).
    let dbrt_out = crate::convert_repack::wants_dbrt(spec.format.as_deref(), &spec.output_name);
    // NXDB-51: an NXDB model folder output (`format: "nxdb"` or a `.nxdbm` name) is imported, not compiled.
    let nxdb_out = crate::convert_repack::wants_nxdb(spec.format.as_deref(), &spec.output_name);
    let requested_fmt = match spec.format.as_deref() {
        _ if dbrt_out || nxdb_out => OutputContainerFormat::NexusV1,
        Some(f) => match OutputContainerFormat::from_str(f) {
            Ok(v) => v,
            Err(_) => {
                let _ = state
                    .jobs
                    .finish_failed(&id, "the conversion format was refused");
                on_job_terminal(&state, &id, false);
                return;
            }
        },
        None => OutputContainerFormat::Auto,
    };
    let resolved_fmt = match requested_fmt {
        OutputContainerFormat::Auto => {
            if spec
                .output_name
                .trim()
                .to_ascii_lowercase()
                .ends_with(".nxm")
            {
                OutputContainerFormat::NxmV2
            } else {
                OutputContainerFormat::NexusV1
            }
        }
        explicit => explicit,
    };
    let target = match resolved_fmt {
        _ if nxdb_out => crate::convert_repack::TargetContainer::Nxdb,
        _ if dbrt_out => crate::convert_repack::TargetContainer::Dbrt,
        OutputContainerFormat::NxmV2 => crate::convert_repack::TargetContainer::NxmV2,
        _ => crate::convert_repack::TargetContainer::NexusV1,
    };
    // NXDB-51: an NXDB folder keeps its `.nxdbm` suffix in the model name (the direct-load listing names it
    // `<name>.nxdbm`, and chats ask for it by that name), so the name is not stripped by `validate_model_name`;
    // strip it here only to build `<name>.nxdbm` once (PC check 2026-12-20: stripping it in the validator made the
    // chat lookup miss the folder).
    let clean_out = if target == crate::convert_repack::TargetContainer::Nxdb {
        clean_out
            .strip_suffix(".nxdbm")
            .unwrap_or(&clean_out)
            .to_string()
    } else {
        clean_out
    };
    let ext = target.extension();
    if !state.models_dir.exists() && fs::create_dir_all(&state.models_dir).is_err() {
        let _ = state
            .jobs
            .finish_failed(&id, "the models folder could not be opened");
        on_job_terminal(&state, &id, false);
        return;
    }
    let output_path = state.models_dir.join(format!("{clean_out}.{ext}"));
    // SECURITY: a private staging file for `.dbrt` output and `.nxm` repacks, removed on every path (CWE-459).
    let staged_path = match crate::convert_repack::staging_path(&state.models_dir, &clean_out) {
        Ok(p) => p,
        Err(_) => {
            let _ = state
                .jobs
                .finish_failed(&id, "the conversion staging folder could not be created");
            on_job_terminal(&state, &id, false);
            return;
        }
    };
    // NXDB-51: an NXDB output is a folder, staged as a folder beside the staging file. Cleanup removes the output
    // folder only when this job created it, never one that was there before (CWE-459, data-loss guard).
    let staged_dir = staged_path.with_extension("nxdbm");
    let output_was_there = output_path.exists();
    let group_size = spec.group_size.unwrap_or(128).clamp(1, 4096);
    let opts = CompileOptions {
        policy,
        group_size,
        verify_digest: spec.verify_digest,
    };

    let source = {
        let p = std::path::Path::new(&spec.source);
        // NXDB-51: an NXDB model folder in the models folder resolves like a model file.
        let in_models = state.models_dir.join(p);
        if !p.is_absolute()
            && !p.exists()
            && (in_models.is_file() || crate::convert_repack::is_nxdb_source(&in_models))
        {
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
    let staged_bg = staged_path.clone();
    let staged_dir_bg = staged_dir.clone();
    // DRV-15: the drive write safeguards switched on in the Safeguards page apply to conversions too (never from
    // the request: CWE-20).
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let result = tokio::task::spawn_blocking(move || {
        let write_guard = std::sync::Arc::new(nexus_ollama::write_guard::WriteGuard::new(write_cfg)?);
        let _write_scope = nexus_ollama::write_guard::enter_scope(std::sync::Arc::clone(&write_guard));
        // The compiler re-reads and verifies what it wrote. A digest failure there means the bytes on disk differ
        // from what was written (owner's PC 2026-11-30, intermittent); the conversion is retried once, and a second
        // failure fails the job with the digest error. Nothing unverified is ever published (CWE-345, NIST SI-7).
        // Repack (desktop parity with `nexus-ollama dbrt-pack` / `dbrt-unpack`): a NEXUS container source keeps its
        // tensors unchanged; its own lineage already holds the conversion's fidelity gate.
        // NXDB-51: GGUF -> NXDB model folder (bytes unchanged, every partition hashed on the way), and NXDB model
        // folder -> `.nexus` / `.nxm` / `.dbrt`. The lineage hashes the folder's `model.nxdbp`, which records the
        // source SHA-256 and every partition root.
        let src_path = std::path::Path::new(&source);
        let from_nxdb = crate::convert_repack::is_nxdb_source(src_path);
        if target == crate::convert_repack::TargetContainer::Nxdb || from_nxdb {
            let manifest = if from_nxdb {
                crate::convert_repack::repack_nxdb(src_path, &output_path_bg, target, &staged_bg, opts.policy)?
            } else {
                crate::convert_repack::import_gguf_as_nxdb(src_path, &output_path_bg, &staged_dir_bg)?
            };
            log_write_guard("conversion", &write_guard.report());
            let mut entry = crate::conversion_lineage::build_entry(
                &crate::convert_repack::lineage_file(src_path),
                &crate::convert_repack::lineage_file(&output_path_bg),
                &manifest,
                target.compile_format(),
                &opts,
                Some(job_id),
            )
            .map_err(|e| RuntimeError::Format(format!("the lineage entry could not be built: {e}")))?;
            let base = |p: &std::path::Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            entry.input.name = base(src_path);
            entry.output.name = base(&output_path_bg);
            entry.output.format = target.label().to_string();
            if from_nxdb {
                entry.input.format = "nxdb".to_string();
            }
            entry.recipe.container = if from_nxdb {
                format!("{} (from an NXDB model folder)", target.label())
            } else {
                "nxdb (import, tensor bytes unchanged)".to_string()
            };
            entry.fidelity_gate = Some(crate::fidelity_gate::FidelityGateRecord {
                verdict: "not-applicable".to_string(),
                basis: if from_nxdb {
                    "NXDB source: chunks hashed on read; tensors kept or transcoded as a direct GGUF load would".to_string()
                } else {
                    "NXDB import: GGUF tensor bytes stored unchanged and hashed".to_string()
                },
                threshold: None,
                measured: None,
                accepted_by_user: false,
            });
            crate::conversion_lineage::append_lineage(&models_dir, &entry).map_err(|e| {
                RuntimeError::Format(format!("the lineage ledger could not be written: {e}"))
            })?;
            return Ok(manifest);
        }
        if crate::convert_repack::is_container_source(std::path::Path::new(&source)) {
            let (manifest, _from) = crate::convert_repack::repack(
                std::path::Path::new(&source),
                &output_path_bg,
                target,
                &staged_bg,
            )?;
            log_write_guard("conversion", &write_guard.report());
            let mut entry = crate::conversion_lineage::build_entry(
                std::path::Path::new(&source),
                &output_path_bg,
                &manifest,
                target.compile_format(),
                &opts,
                Some(job_id),
            )
            .map_err(|e| RuntimeError::Format(format!("the lineage entry could not be built: {e}")))?;
            entry.output.format = target.label().to_string();
            entry.recipe.container = format!("{} (repack, tensors unchanged)", target.label());
            entry.fidelity_gate = Some(crate::fidelity_gate::FidelityGateRecord {
                verdict: "not-applicable".to_string(),
                basis: "repack: tensor bytes copied unchanged from a verified NEXUS container".to_string(),
                threshold: None,
                measured: None,
                accepted_by_user: false,
            });
            crate::conversion_lineage::append_lineage(&models_dir, &entry).map_err(|e| {
                RuntimeError::Format(format!("the lineage ledger could not be written: {e}"))
            })?;
            return Ok(manifest);
        }
        // `.dbrt` output is compiled to the staging `.nexus` first, then packed.
        let compile_to = if target == crate::convert_repack::TargetContainer::Dbrt {
            staged_bg.clone()
        } else {
            output_path_bg.clone()
        };
        // A PyTorch checkpoint goes through the sandboxed converter first; the copy is removed when this task ends.
        let torch = crate::torch_source::prepare(src_path, &models_dir)?;
        let source = match &torch {
            Some(t) => t.folder.to_string_lossy().into_owned(),
            None => source,
        };
        let recorded = torch.as_ref().map_or(std::path::Path::new(&source), |t| t.checkpoint.as_path());
        let manifest = match compile_auto_format(&source, None, &compile_to, &opts, resolved_fmt) {
            Err(nexus_ollama::Error::Digest { .. }) => {
                eprintln!(
                    "[nexus-runtime] warning: a converted model failed its read-back integrity check; converting again \
                     (check the output drive and memory if this repeats)"
                );
                compile_auto_format(&source, None, &compile_to, &opts, resolved_fmt)?
            }
            other => other?,
        };
        if target == crate::convert_repack::TargetContainer::Dbrt {
            crate::convert_repack::pack_staged_as_dbrt(&staged_bg, &output_path_bg)?;
        }
        log_write_guard("conversion", &write_guard.report());
        let mut entry = crate::conversion_lineage::build_entry(
            recorded,
            &output_path_bg,
            &manifest,
            resolved_fmt,
            &opts,
            Some(job_id),
        )
        .map_err(|e| RuntimeError::Format(format!("the lineage entry could not be built: {e}")))?;
        if torch.is_some() {
            entry.input.format = "pytorch".to_string();
        }
        if target == crate::convert_repack::TargetContainer::Dbrt {
            entry.output.format = "dbrt".to_string();
            entry.recipe.container = "dbrt".to_string();
        }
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
                return Err(RuntimeError::Format(gate.reason.unwrap_or_else(|| {
                    "the fidelity gate held the conversion".to_string()
                })));
            }
            other => crate::fidelity_gate::FidelityGateRecord {
                verdict: other.to_string(),
                basis: gate.basis,
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: false,
            },
        });
        crate::conversion_lineage::append_lineage(&models_dir, &entry).map_err(|e| {
            RuntimeError::Format(format!("the lineage ledger could not be written: {e}"))
        })?;
        Ok(manifest)
    })
    .await;

    if state.jobs.is_cancelled(&id) {
        let _ = fs::remove_file(&output_path);
        let _ = fs::remove_file(&staged_path);
        cleanup_nxdb_output(&output_path, &staged_dir, output_was_there);
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    match result {
        Ok(Ok(_manifest)) => {
            // The staging folder is removed when this job leaves it empty (PC check 2026-12-20, NXDB-51).
            if let Some(dir) = staged_path.parent() {
                let _ = fs::remove_dir(dir);
            }
            state.jobs.progress(&id, 1, Some(2));
            // Invalidate any cached engine under the same name so reloads
            // pick up the fresh file (same behavior as the sync route). An NXDB folder is named with its suffix.
            if target == crate::convert_repack::TargetContainer::Nxdb {
                state.unload_engine(&format!("{clean_out}.nxdbm")).await;
            } else {
                state.unload_engine(&clean_out).await;
            }
            state.jobs.progress(&id, 2, Some(2));
            let _ = state.jobs.finish_completed(&id, 2, 2);
            on_job_terminal(&state, &id, true);
        }
        Ok(Err(lineage_err)) => {
            let _ = fs::remove_file(&output_path);
            let _ = fs::remove_file(&staged_path);
            cleanup_nxdb_output(&output_path, &staged_dir, output_was_there);
            let detail = match lineage_err {
                RuntimeError::Format(msg)
                    if msg.contains("lineage") || msg.contains("fidelity") =>
                {
                    msg
                }
                // Mock audit MA-21: say WHY (unsupported tensor, unknown quant type), with
                // paths stripped and the length bounded (CWE-209, CWE-200). It used to be
                // only "the conversion failed", so every failure looked the same.
                other => format!(
                    "the conversion failed ({}); no output was kept",
                    crate::sandboxed_converter::display_safe_reason(&other.to_string(), 400)
                ),
            };
            let _ = state.jobs.finish_failed(&id, &detail);
            on_job_terminal(&state, &id, false);
        }
        Err(_) => {
            let _ = fs::remove_file(&output_path);
            let _ = fs::remove_file(&staged_path);
            cleanup_nxdb_output(&output_path, &staged_dir, output_was_there);
            let _ = state
                .jobs
                .finish_failed(&id, "the conversion worker stopped unexpectedly");
            on_job_terminal(&state, &id, false);
        }
    }
}

/// NXDB-51: removes a failed or cancelled job's NXDB folders: the staged folder always, the output folder only when
/// it was not there before the job started (an existing folder of that name is never deleted).
///
/// Security: both paths are built from the validated output name inside the models folder (CWE-22); the
/// pre-existence check keeps a refused name from deleting someone's model (CWE-459).
fn cleanup_nxdb_output(
    output: &std::path::Path,
    staged_dir: &std::path::Path,
    output_was_there: bool,
) {
    let _ = fs::remove_dir_all(staged_dir);
    // The private staging folder goes too once it is empty (`remove_dir` never removes a folder with files).
    if let Some(dir) = staged_dir.parent() {
        let _ = fs::remove_dir(dir);
    }
    if !output_was_there && output.is_dir() {
        let _ = fs::remove_dir_all(output);
    }
}

/// Prints one line when the drive write safeguards acted during a model write (DRV-15), so a slow or paused
/// conversion is explained in the runtime log.
///
/// Security: only counts and fixed event kinds are printed, never a path (CWE-532, CWE-200).
pub(crate) fn log_write_guard(what: &str, r: &nexus_ollama::write_guard::WriteReport) {
    let throttled = r.throttle.as_ref().map(|t| t.cycles).unwrap_or(0);
    if r.cooldowns == 0 && throttled == 0 && r.events.is_empty() {
        return;
    }
    let mut kinds: Vec<&str> = r.events.iter().map(|e| e.kind.as_str()).collect();
    kinds.dedup();
    eprintln!(
        "[nexus-runtime] drive safeguards during {what}: {} write cool-down(s), {throttled} throttle cycle(s), \
         {:.0} ms paused; events: {}",
        r.cooldowns,
        r.paused_ms,
        if kinds.is_empty() { "none".to_string() } else { kinds.join(", ") }
    );
}

/// The terminal bookkeeping every runner shares (`UNX-RUN-08`): release
/// the device lease, promote the next queued job on that device (spawning
/// its runner) and, when the job is an array child, drive the parent.
pub fn on_job_terminal(state: &Arc<crate::server::RuntimeAppState>, id: &str, ok: bool) {
    let record = state.jobs.get(id);
    if let Some(parent) = record.as_ref().and_then(|r| r.parent.clone()) {
        state.jobs.record_child_terminal(&parent, id, ok);
    }
    if let Some(promoted) = state.jobs.release_and_promote(id) {
        if let Some((spec, _cancel)) = state.jobs.runner_handle(&promoted) {
            match spec {
                JobSpec::Convert(convert) => {
                    tokio::spawn(run_convert_job(Arc::clone(state), promoted, convert));
                }
                JobSpec::Preview(preview) => {
                    tokio::spawn(run_preview_job(Arc::clone(state), promoted, preview));
                }
                JobSpec::Image(image) => {
                    tokio::spawn(run_image_job(Arc::clone(state), promoted, image));
                }
                JobSpec::Video(video) => {
                    tokio::spawn(run_video_job(Arc::clone(state), promoted, video));
                }
                JobSpec::AudioGen(audio) => {
                    tokio::spawn(run_audio_job(Arc::clone(state), promoted, audio));
                }
                JobSpec::Production(production) => {
                    tokio::spawn(crate::production_job::run_production_job(
                        Arc::clone(state),
                        promoted,
                        production,
                    ));
                }
                JobSpec::Embed(embed) => {
                    tokio::spawn(run_embed_job(Arc::clone(state), promoted, embed));
                }
                _ => {}
            }
        }
    }
}

/// The fixed, harmless prompt an image preview renders (UNX-RUN-08). The
/// caller never supplies preview text, so a preview cannot be used to slip a
/// prompt past the gates; it still passes them like every other render.
pub const PREVIEW_IMAGE_PROMPT: &str = "a calm mountain lake at sunrise, soft light";
/// Preview size and steps: small and short so a preview stays a preview
/// (CWE-400). SD-Turbo makes a usable picture in 1 to 4 steps; the multi-step
/// backend is asked for the same 4 steps at this size.
pub const PREVIEW_IMAGE_SIDE: u32 = 256;
/// Steps of an image preview.
pub const PREVIEW_IMAGE_STEPS: u32 = 4;
/// Fixed seed of an image preview, so the same model gives the same preview.
pub const PREVIEW_IMAGE_SEED: u64 = 7;

/// Runs a preview job (`UNX-RUN-08`). The queue, the scheduling and the
/// record are real. An `image` preview renders a small fixed picture through
/// the native image backend (`image_produce.rs`: SD-Turbo or the multi-step
/// SD 2 pipeline) when one is installed, under the same consent, prompt and
/// pixel gates as `POST /v1/nexus/image/generate`, and records the stored
/// output on the job. With no image backend, and for `audio` and `text`
/// previews, the render refuses honestly - a fixed message, no fake preview.
pub async fn run_preview_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    spec: PreviewJobSpec,
) {
    let _ = state.jobs.set_running(&id);
    state.jobs.progress(&id, 0, Some(2));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    state.jobs.progress(&id, 1, Some(2));
    if spec.preview_kind == "image" {
        let req = crate::image_produce::ImageRequest {
            prompt: PREVIEW_IMAGE_PROMPT.to_string(),
            width: PREVIEW_IMAGE_SIDE,
            height: PREVIEW_IMAGE_SIDE,
            steps: Some(PREVIEW_IMAGE_STEPS),
            seed: Some(PREVIEW_IMAGE_SEED),
            consent_id: None,
            init: None,
            strength: 1.0,
            negative: None,
            guidance: None,
            sampler: None,
            // Full render: tiny-VAE preview decode (OGEC-14) is SD-Turbo only.
            preview: false,
            instruct: None,
            adapters: Vec::new(),
            engine: None,
        };
        // SECURITY: the render goes through `produce_image`, so the prompt
        // gate, the fail-closed pixel gate and the provenance mark apply
        // exactly as on the image route (UNX-SEC-15, EU AI Act Art. 50).
        match crate::image_produce::produce_image(&state, req).await {
            Some(Ok(out)) => {
                let _ = state
                    .jobs
                    .finish_completed_with_output(&id, 2, 2, &out.record.id);
                on_job_terminal(&state, &id, true);
                return;
            }
            Some(Err((_, reason))) => {
                let _ = state
                    .jobs
                    .finish_failed(&id, &format!("the preview render was refused: {reason}"));
                on_job_terminal(&state, &id, false);
                return;
            }
            None => {}
        }
    }
    // No backend serves this preview kind here (`UNX-D6`): refuse honestly.
    let refusal = crate::image_backend::preview_refusal();
    let _ = state.jobs.finish_failed(&id, refusal);
    on_job_terminal(&state, &id, false);
}

/// Runs an image generation or edit job (`UNX-API-08`): long work that
/// reports progress per stage (plan, validate, render) and honours a
/// cancel at every stage boundary. Since 2026-12-07 a `text-to-image` job
/// renders through the native image backend (`image_produce.rs`) when one is
/// installed, with the same gates as the image route, and records the stored
/// output on the job; the render itself is one blocking generation, so a
/// cancel during it takes effect at the next boundary (the output is then
/// already stored and marked). Since 2026-12-26 (LTX-E14) an edit names its
/// starting picture: a stored output, or a job whose output it waits for. An
/// edit without one is refused by name; with no backend the render refuses
/// honestly (`UNX-D6`).
pub async fn run_image_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    spec: ImageJobSpec,
) {
    let _ = state.jobs.set_running(&id);
    // Stage 0: the plan (the device lease is already held).
    state.jobs.progress(&id, 0, Some(3));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    // Stage 1: validate through the `UNX-RUN-09` contract (the route
    // validated already; this is the same check on the record's spec).
    let refusals =
        crate::image_backend::validate_image_gen_request(&crate::image_backend::ImageGenRequest {
            task: Some(spec.task.clone()),
            prompt: Some(spec.prompt.clone()),
            negative_prompt: spec.negative_prompt.clone(),
            width: spec.width,
            height: spec.height,
            steps: spec.steps,
            cfg_scale: spec.cfg_scale,
            seed: spec.seed,
            sampler_name: spec.sampler_name.clone(),
            denoising_strength: spec.denoising_strength,
            model: spec.model.clone(),
        });
    if !refusals.is_empty() {
        let _ = state.jobs.finish_failed(
            &id,
            &format!("the image request was refused: {}", refusals.join("; ")),
        );
        on_job_terminal(&state, &id, false);
        return;
    }
    state.jobs.progress(&id, 1, Some(3));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    // Stage 2: the render through the native backend when one is installed.
    state.jobs.progress(&id, 2, Some(3));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    let source = match (&spec.source, spec.task.as_str()) {
        (None, "text-to-image") => Ok(None),
        (Some(PictureSource::Output(out)), "image-to-image" | "instruction-editing") => {
            Ok(Some(out.clone()))
        }
        (Some(PictureSource::Job(job)), "image-to-image" | "instruction-editing") => {
            wait_for_output(&state, &id, job).await.map(Some)
        }
        // SECURITY/CWE-20: an edit without its starting picture is refused by
        // name instead of being run as text-to-image.
        (None, _) => Err(
            "image edit jobs need a starting picture made here; send an outside picture to POST /v1/nexus/image/generate with a consent",
        ),
        _ => Err("this task takes no starting picture"),
    };
    let init = match source {
        Ok(out) => out.map(crate::image_produce::InitSource::Output),
        Err(why) => {
            if state.jobs.is_cancelled(&id) {
                let _ = state.jobs.finish_cancelled(&id);
            } else {
                let _ = state.jobs.finish_failed(&id, why);
            }
            on_job_terminal(&state, &id, false);
            return;
        }
    };
    let req = spec.request(init);
    // LTX-E14: the engine is part of what was agreed when the job was queued.
    if let Some(want) = spec.engine.as_deref() {
        let now = crate::image_produce::pick_backend(&state.models_dir, &req).map(|b| b.name());
        if now != Some(want) {
            let _ = state.jobs.finish_failed(
                &id,
                "the engine this job was queued for would no longer serve it; queue it again",
            );
            on_job_terminal(&state, &id, false);
            return;
        }
    }
    match crate::image_produce::produce_image(&state, req).await {
        Some(Ok(out)) => {
            let _ = state
                .jobs
                .finish_completed_with_output(&id, 3, 3, &out.record.id);
            on_job_terminal(&state, &id, true);
        }
        Some(Err((_, reason))) => {
            let _ = state
                .jobs
                .finish_failed(&id, &format!("the image render was refused: {reason}"));
            on_job_terminal(&state, &id, false);
        }
        None => {
            let _ = state
                .jobs
                .finish_failed(&id, crate::image_backend::preview_refusal());
            on_job_terminal(&state, &id, false);
        }
    }
}

/// How long an edit may wait for a source job that has not started although it was queued first.
const SOURCE_START_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits for the output of `source`, the job an edit builds on (LTX-E14).
///
/// Both jobs wait in the same first-in, first-out queue, so the source has already run or is running when the edit
/// gets its turn. The exception is a restart after which the edit was resumed first: the source would then wait behind
/// the edit for ever, so a source that does not start is a refusal, not a wait (CWE-833).
async fn wait_for_output(
    state: &Arc<crate::server::RuntimeAppState>,
    id: &str,
    source: &str,
) -> Result<String, &'static str> {
    let started = std::time::Instant::now();
    loop {
        if state.jobs.is_cancelled(id) {
            return Err("cancelled");
        }
        let Some(record) = state.jobs.get(source) else {
            return Err("the job this edit builds on is gone");
        };
        match (record.state, record.output_id) {
            (JobState::Completed, Some(out)) => return Ok(out),
            (JobState::Queued, _) if started.elapsed() > SOURCE_START_GRACE => {
                return Err("the job this edit builds on has not started; start it first")
            }
            (JobState::Queued | JobState::Running | JobState::CancelRequested, _) => {}
            _ => return Err("the job this edit builds on did not finish"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Runs a video or audio generation job (`UNX-API-09`): the same stage
/// discipline as the image job (plan, validate, render - cancel
/// honoured at every boundary). The render refuses honestly until a
/// backend serves it (`UNX-D6`); the completed artifact is a
/// digest-keyed file handle with its generation record (`UNX-SEC-08`).
/// What stage 2 of a media generation job renders natively (`UNX-RUN-10`, 2026-12-08).
enum NativeRender {
    Video(crate::video_produce::VideoGen),
    Audio(crate::audio_produce::AudioRequest),
}

async fn run_media_generation_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    request: crate::video_audio_backend::GenerationRequest,
    native: NativeRender,
) {
    let _ = state.jobs.set_running(&id);
    state.jobs.progress(&id, 0, Some(3));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    // Stage 1: validate through the `UNX-RUN-10` contract.
    let refusals = crate::video_audio_backend::validate_generation_request(&request);
    if !refusals.is_empty() {
        let _ = state.jobs.finish_failed(
            &id,
            &format!(
                "the generation request was refused: {}",
                refusals.join("; ")
            ),
        );
        on_job_terminal(&state, &id, false);
        return;
    }
    state.jobs.progress(&id, 1, Some(3));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    // Stage 2: the render - native when the backend is installed (SD 2.1 Text2Video-Zero for video, MusicGen for
    // audio; UNX-RUN-10, 2026-12-08), otherwise refused honestly.
    state.jobs.progress(&id, 2, Some(3));
    if state.jobs.is_cancelled(&id) {
        let _ = state.jobs.finish_cancelled(&id);
        on_job_terminal(&state, &id, false);
        return;
    }
    let outcome: Option<Result<String, String>> = match native {
        NativeRender::Video(v) if crate::video_produce::backend_installed(&state) => Some(
            crate::video_produce::produce_video(&state, v)
                .await
                .map(|o| o.record.id)
                .map_err(|(_, r)| r),
        ),
        NativeRender::Audio(a) => crate::audio_produce::produce_audio(&state, a)
            .await
            .map(|r| r.map(|o| o.record.id).map_err(|(_, r)| r)),
        _ => None,
    };
    match outcome {
        Some(Ok(output_id)) => {
            let _ = state
                .jobs
                .finish_completed_with_output(&id, 3, 3, &output_id);
            on_job_terminal(&state, &id, true);
        }
        Some(Err(reason)) => {
            let _ = state
                .jobs
                .finish_failed(&id, &format!("the render was refused: {reason}"));
            on_job_terminal(&state, &id, false);
        }
        None => {
            let _ = state
                .jobs
                .finish_failed(&id, crate::video_audio_backend::render_refusal());
            on_job_terminal(&state, &id, false);
        }
    }
}

/// Runs a video generation job (`UNX-API-09`).
pub async fn run_video_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    spec: VideoJobSpec,
) {
    let native = NativeRender::Video(crate::video_produce::VideoGen {
        task: spec.task.clone(),
        prompt: spec.prompt.clone(),
        negative: spec.negative_prompt.clone().unwrap_or_default(),
        width: spec.width,
        height: spec.height,
        frames: spec.frames,
        fps: spec.fps,
        steps: spec.steps,
        guidance: spec.cfg_scale,
        seed: spec.seed,
        motion_bucket_id: spec.motion_bucket_id,
        strength: None,
        init_image_handle: spec.init_image_handle.clone(),
        // Jobs carry no consent id: image-to-video jobs are refused by the consent rule (use the direct route).
        consent_id: None,
    });
    run_media_generation_job(
        state,
        id,
        crate::video_audio_backend::GenerationRequest {
            task: Some(spec.task),
            prompt: Some(spec.prompt),
            negative_prompt: spec.negative_prompt,
            width: spec.width,
            height: spec.height,
            frames: spec.frames,
            fps: spec.fps,
            motion_bucket_id: spec.motion_bucket_id,
            noise_aug_strength: spec.noise_aug_strength,
            steps: spec.steps,
            cfg_scale: spec.cfg_scale,
            seed: spec.seed,
            duration_secs: None,
            temperature: None,
            top_k: None,
            model: spec.model,
            init_image_handle: spec.init_image_handle,
        },
        native,
    )
    .await;
}

/// Runs an audio generation job (`UNX-API-09`).
pub async fn run_audio_job(
    state: Arc<crate::server::RuntimeAppState>,
    id: String,
    spec: AudioJobSpec,
) {
    let native = NativeRender::Audio(crate::audio_produce::AudioRequest {
        prompt: spec.prompt.clone(),
        seconds: spec.duration_secs.unwrap_or(10.0),
        seed: spec.seed,
        temperature: spec.temperature.unwrap_or(1.0) as f32,
        top_k: spec.top_k.unwrap_or(250) as usize,
        consent_id: None,
        nexus_inject: false,
    });
    run_media_generation_job(
        state,
        id,
        crate::video_audio_backend::GenerationRequest {
            task: Some(spec.task),
            prompt: Some(spec.prompt),
            negative_prompt: None,
            width: None,
            height: None,
            frames: None,
            fps: None,
            motion_bucket_id: None,
            noise_aug_strength: None,
            steps: None,
            cfg_scale: spec.cfg_scale,
            seed: spec.seed,
            duration_secs: spec.duration_secs,
            temperature: spec.temperature,
            top_k: spec.top_k,
            model: spec.model,
            init_image_handle: None,
        },
        native,
    )
    .await;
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

// =============================================================================
// Tests (`UNX-RUN-08`: the device queue and the job arrays)
// =============================================================================

#[cfg(test)]
mod run08_tests {
    use super::*;

    /// 2026-12-07 (UNX-API-08 / UNX-RUN-08 renders): a completed render names
    /// its stored output; older snapshots without the field still load, and a
    /// record without an output does not serialize the key.
    #[test]
    fn a_completed_render_names_its_output_and_old_records_still_load() {
        let registry = JobRegistry::new(None);
        let rec = registry
            .create(
                JobKind::Preview,
                "p",
                JobSpec::Preview(PreviewJobSpec {
                    source: "m".into(),
                    preview_kind: "image".into(),
                    device: "cpu".into(),
                }),
            )
            .unwrap();
        let _ = registry.set_running(&rec.id);
        let long = format!("out_{}", "a".repeat(200));
        let done = registry
            .finish_completed_with_output(&rec.id, 2, 2, &long)
            .unwrap();
        assert_eq!(done.state, JobState::Completed);
        assert_eq!(
            done.output_id.as_deref().map(str::len),
            Some(64),
            "cut to 64 characters"
        );
        let mut v = serde_json::to_value(&done).unwrap();
        v.as_object_mut().unwrap().remove("output_id");
        let old: JobRecord = serde_json::from_value(v).unwrap();
        assert!(old.output_id.is_none());
        assert!(!serde_json::to_string(&old).unwrap().contains("output_id"));
    }

    #[test]
    fn the_device_queue_schedules_fifo_and_promotes_on_release() {
        let registry = JobRegistry::new(None);
        let a = registry
            .create(
                JobKind::Preview,
                "a",
                JobSpec::Preview(PreviewJobSpec {
                    source: "m".into(),
                    preview_kind: "text".into(),
                    device: "gpu:0".into(),
                }),
            )
            .expect("creates");
        let b = registry
            .create(
                JobKind::Preview,
                "b",
                JobSpec::Preview(PreviewJobSpec {
                    source: "m".into(),
                    preview_kind: "text".into(),
                    device: "gpu:0".into(),
                }),
            )
            .expect("creates");
        // The first acquires the slot; the second queues FIFO.
        assert!(registry.acquire(&a.id, "gpu:0").expect("acquires"));
        assert!(!registry.acquire(&b.id, "gpu:0").expect("queues"));
        assert_eq!(registry.queued_on("gpu:0"), vec![b.id.clone()]);
        assert_eq!(
            registry.get(&b.id).unwrap().device.as_deref(),
            Some("gpu:0")
        );
        // The release promotes the queued job.
        let promoted = registry.release_and_promote(&a.id).expect("promotes");
        assert_eq!(promoted, b.id);
        assert!(registry.queued_on("gpu:0").is_empty());
        // Queue-policy bounds.
        assert!(registry.set_queue_policy("gpu:1", 0).is_err());
        assert!(registry.set_queue_policy("gpu:1", 9).is_err());
        registry.set_queue_policy("gpu:1", 4).expect("sets");
    }

    #[test]
    fn an_array_parent_completes_from_its_children() {
        let registry = JobRegistry::new(None);
        let parent = registry
            .create(JobKind::Array, "conversion array", JobSpec::Array)
            .expect("creates");
        let c1 = registry
            .create_child(
                &parent.id,
                JobKind::Convert,
                "one",
                JobSpec::Convert(ConvertJobSpec {
                    source: "one.gguf".into(),
                    output_name: "one".into(),
                    policy: None,
                    format: None,
                    group_size: None,
                    verify_digest: false,
                    accept_low_fidelity: false,
                    min_mean_cosine_similarity: None,
                }),
            )
            .expect("creates child");
        let c2 = registry
            .create_child(
                &parent.id,
                JobKind::Convert,
                "two",
                JobSpec::Convert(ConvertJobSpec {
                    source: "two.gguf".into(),
                    output_name: "two".into(),
                    policy: None,
                    format: None,
                    group_size: None,
                    verify_digest: false,
                    accept_low_fidelity: false,
                    min_mean_cosine_similarity: None,
                }),
            )
            .expect("creates child");
        assert_eq!(
            registry.get(&parent.id).unwrap().children,
            vec![c1.id.clone(), c2.id.clone()]
        );
        assert_eq!(registry.get(&parent.id).unwrap().progress_total, Some(2));
        assert_eq!(registry.children_of(&parent.id).len(), 2);
        // One child terminal: the parent reports progress, stays active.
        assert!(registry
            .record_child_terminal(&parent.id, &c1.id, true)
            .is_none());
        assert_eq!(registry.get(&parent.id).unwrap().progress_done, 1);
        // The second fails: the parent completes failed with the count message.
        let done = registry
            .record_child_terminal(&parent.id, &c2.id, false)
            .expect("parent completes");
        assert_eq!(done.state, JobState::Failed);
        assert!(done.error.as_deref().unwrap().contains("child jobs failed"));
        // A completed-only array completes completed.
        let registry = JobRegistry::new(None);
        let parent = registry
            .create(JobKind::Array, "conversion array", JobSpec::Array)
            .expect("creates");
        let c1 = registry
            .create_child(&parent.id, JobKind::Convert, "one", JobSpec::Array)
            .expect("creates child");
        let done = registry
            .record_child_terminal(&parent.id, &c1.id, true)
            .expect("parent completes");
        assert_eq!(done.state, JobState::Completed);
    }

    #[test]
    fn terminal_states_are_sticky_after_limit_stop_and_set_cancel_flag() {
        let registry = JobRegistry::new(None);
        let rec = registry
            .create(JobKind::Array, "limited job", JobSpec::Array)
            .expect("creates");
        let _ = registry.set_running(&rec.id).expect("runs");
        let stop = crate::production_limits::LimitStop {
            job_id: rec.id.clone(),
            limit: "disk".into(),
            cause: "disk-cap-exceeded".into(),
            sampled: 9_000_000.0,
            cap: 10_240.0,
            unit: "mb".into(),
        };
        let stopped =
            crate::production_limits::stop_job_for_limit(&registry, &stop).expect("stopped");
        assert_eq!(stopped.state, JobState::Failed);
        assert_eq!(stopped.error.as_deref(), Some("disk-cap-exceeded"));
        assert!(registry.is_cancelled(&rec.id));
        let original_finished_at = stopped.finished_at.clone();

        for later in [
            registry
                .finish_failed(&rec.id, "later-worker-error")
                .expect("sticky failed"),
            registry
                .finish_completed(&rec.id, 1, 1)
                .expect("sticky completed"),
            registry
                .finish_completed_with_output(&rec.id, 1, 1, "out_ignored")
                .expect("sticky completed_with_output"),
            registry
                .finish_cancelled(&rec.id)
                .expect("sticky cancelled"),
        ] {
            assert_eq!(later.state, JobState::Failed);
            assert_eq!(later.error.as_deref(), Some("disk-cap-exceeded"));
            assert!(later.output_id.is_none());
            assert_eq!(later.finished_at, original_finished_at);
        }

        let cancelled_rec = registry
            .create(JobKind::Array, "cancel flag job", JobSpec::Array)
            .expect("creates");
        let _ = registry.set_running(&cancelled_rec.id).expect("runs");
        let cancelled = registry
            .finish_cancelled(&cancelled_rec.id)
            .expect("cancels");
        assert_eq!(cancelled.state, JobState::Cancelled);
        assert!(registry.is_cancelled(&cancelled_rec.id));
        let after = registry
            .finish_completed(&cancelled_rec.id, 1, 1)
            .expect("stays cancelled");
        assert_eq!(after.state, JobState::Cancelled);
    }
}

#[cfg(test)]
mod turn_tests {
    use super::*;

    fn picture(prompt: &str) -> JobSpec {
        let spec = serde_json::json!({ "task": "text-to-image", "prompt": prompt });
        JobSpec::Image(serde_json::from_value(spec).unwrap())
    }

    fn ask(reg: &JobRegistry, turn: &str, key: &str) -> Result<(JobRecord, bool), &'static str> {
        reg.create_in_turn(
            turn,
            key,
            key,
            JobKind::Image,
            "quick-picture",
            picture(key),
        )
    }

    #[test]
    fn ltx_e14_a_retry_returns_the_first_job_also_after_a_restart() {
        let path = std::env::temp_dir().join(format!("nexus-turn-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let reg = JobRegistry::new(Some(path.clone()));
        let (first, new) = ask(&reg, "t1", "a").unwrap();
        assert!(new && first.turn.as_ref().unwrap().number == 1);
        let (second, _) = ask(&reg, "t1", "b").unwrap();
        assert_eq!(second.turn.as_ref().unwrap().number, 2);
        let (again, new) = ask(&reg, "t1", "a").unwrap();
        assert!(!new && again.id == first.id);
        // Another request under the same key is an error, not a silent second meaning.
        let other = reg.create_in_turn(
            "t1",
            "a",
            "x",
            JobKind::Image,
            "quick-picture",
            picture("x"),
        );
        assert_eq!(other.unwrap_err(), TURN_KEY_REUSED);
        // Numbers and keys belong to one turn.
        assert_eq!(ask(&reg, "t2", "a").unwrap().0.turn.unwrap().number, 1);
        drop(reg);
        let reg = JobRegistry::new(Some(path.clone()));
        let (after, new) = ask(&reg, "t1", "a").unwrap();
        assert!(!new && after.id == first.id && after.state == JobState::Interrupted);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ltx_e14_copies_of_one_request_make_one_job_and_a_turn_is_capped() {
        let reg = Arc::new(JobRegistry::new(None));
        let ids: std::collections::BTreeSet<String> = (0..16)
            .map(|_| {
                let r = Arc::clone(&reg);
                std::thread::spawn(move || ask(&r, "t", "same").unwrap().0.id)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert_eq!((ids.len(), reg.turn_jobs("t").len()), (1, 1));
        for i in 1..MAX_TURN_JOBS {
            ask(&reg, "t", &format!("k{i}")).unwrap();
        }
        assert_eq!(ask(&reg, "t", "one-more").unwrap_err(), TURN_FULL);
        assert!(
            ask(&reg, "t", "same").is_ok(),
            "a retry still finds its job at the cap"
        );
        let numbers: Vec<u32> = reg
            .turn_jobs("t")
            .iter()
            .map(|r| r.turn.as_ref().unwrap().number)
            .collect();
        assert_eq!(numbers, (1..=MAX_TURN_JOBS).collect::<Vec<_>>());
    }

    #[test]
    fn ltx_e14_older_job_specs_still_load() {
        let JobSpec::Image(i) = picture("a") else {
            unreachable!()
        };
        assert!(i.adapters.is_empty() && i.source.is_none() && i.engine.is_none());
        let text = serde_json::to_string(&i).unwrap();
        assert!(
            !text.contains("adapters") && !text.contains("source"),
            "{text}"
        );
    }
}
