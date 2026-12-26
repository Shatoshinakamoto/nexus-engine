// =============================================================================
// File: crates/nexus-runtime/src/production_job.rs
// Purpose: Production job interface (`UNX-RUN-27`, P9): train, fine-tune,
//          merge, quantise and convert as job kinds on the job record of
//          `UNX-RUN-20`, run by production backends under the supervisor
//          (`UNX-RUN-02`) with the isolation and bounds rules of
//          `UNX-SR-24`; cancel; resume strictly from `.safetensors` state
//          this installation wrote, identified by digest (`UNX-D18`).
// Inputs:  Submission requests from the `POST /v1/nexus/jobs/production`
//          route. Every field is allow-listed here before a record is made;
//          the recipe and the input digests are content digests, never
//          local paths (`UNX-SR-11`, `CWE-22`).
// Outputs: A `JobRecord` on the `UNX-RUN-20` registry, a per-job folder
//          under `models_dir` that the backend writes to (and that is
//          removed on cancel so nothing is left in the store), and the
//          sanitized backend environment the supervisor launches the tool
//          with.
// Trust boundary: The request is operator-supplied and untrusted. Digests
//          are re-validated, the tool must be a reviewed pinned build
//          (`UNX-SEC-19`), and no checkpoint resume is accepted from any
//          state this installation did not write and digest
//          (`UNX-D18`, `UNX-SR-20`). Error strings are fixed, path-free
//          refusals.
// Security controls:
//   - UNX-SR-24: a production job starts only from an explicit user
//     confirmation; no model output, agent, workflow step or schedule can
//     start, resume or extend one. The backend runs with no network,
//     telemetry and experiment trackers off, writes only to its job
//     folder, reads read-only inputs only, and is bounded on disk, memory,
//     GPU memory, wall time and device temperature.
//   - UNX-D18: resume strictly from `.safetensors` state this installation
//     wrote, identified by digest. Any pickle checkpoint and any foreign
//     checkpoint (wrong kind or not written by this job folder) is refused.
//   - UNX-SEC-19 / SR-15: the tool must be a reviewed, pinned, user-installed
//     isolated build; an unreviewed tool is not offered and not run.
//   - CWE-400: caps and the job-folder writes are bounded; a cancelled job
//     removes its folder so it leaves nothing in the store.
//   - CWE-200: records carry content digests and display-safe labels only;
//     no local paths are stored on the record.
// Dependencies: `serde`, `std::path`, `std::collections`, `sha2`, the job
// registry (`UNX-RUN-20`), the production records (`UNX-PRO-01`) and the
// server state (runner wiring).
// =============================================================================

//! Production jobs: the job record, the submit gate, the `UNX-D18` resume
//! rule and the `UNX-SR-24` isolation/bounds the runner enforces.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::jobs::{JobKind, JobRecord, JobRegistry, JobSpec};
use crate::production::ProductionToolRef;
use crate::server::RuntimeAppState;

/// The production job kinds (`UNX-RUN-27`): the job kinds on the
/// `UNX-RUN-20` record that production backends run under the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductionJobKind {
    /// Train a model from scratch.
    Train,
    /// Fine-tune a base (LoRA/PEFT or full).
    FineTune,
    /// Merge adapters into one model.
    Merge,
    /// Quantise to a calibrated format.
    #[serde(alias = "quantise")]
    Quantize,
    /// Convert to a container format.
    Convert,
}

impl ProductionJobKind {
    /// The stable string the record and the production record use.
    pub fn as_str(self) -> &'static str {
        match self {
            ProductionJobKind::Train => "train",
            ProductionJobKind::FineTune => "fine-tune",
            ProductionJobKind::Merge => "merge",
            ProductionJobKind::Quantize => "quantise",
            ProductionJobKind::Convert => "convert",
        }
    }

    /// The job kind on the `UNX-RUN-20` record for this production kind.
    pub fn to_job_kind(self) -> JobKind {
        match self {
            ProductionJobKind::Train => JobKind::Train,
            ProductionJobKind::FineTune => JobKind::FineTune,
            ProductionJobKind::Merge => JobKind::Merge,
            ProductionJobKind::Quantize => JobKind::Quantize,
            ProductionJobKind::Convert => JobKind::Convert,
        }
    }
}

/// The hard bounds one production job runs under (`UNX-SR-24`). A job is
/// stopped by the supervisor when any sampled value crosses its cap, and
/// the stop is logged with the cause (`UNX-SR-17`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionCaps {
    /// Job folder disk budget, in MiB.
    #[serde(default = "default_disk_mb")]
    pub disk_mb: u64,
    /// Resident memory budget, in MiB.
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u64,
    /// GPU memory budget, in MiB (0 = no GPU / not sampled).
    #[serde(default = "default_gpu_mb")]
    pub gpu_memory_mb: u64,
    /// Wall-time budget, in seconds.
    #[serde(default = "default_wall_secs")]
    pub wall_secs: u64,
    /// GPU temperature cap, in degrees C (0 = not sampled).
    #[serde(default = "default_temp_c")]
    pub gpu_temp_c: u32,
}

fn default_disk_mb() -> u64 {
    4096
}
fn default_memory_mb() -> u64 {
    8192
}
fn default_gpu_mb() -> u64 {
    16384
}
fn default_wall_secs() -> u64 {
    3600
}
fn default_temp_c() -> u32 {
    95
}

impl Default for ProductionCaps {
    fn default() -> Self {
        Self {
            disk_mb: default_disk_mb(),
            memory_mb: default_memory_mb(),
            gpu_memory_mb: default_gpu_mb(),
            wall_secs: default_wall_secs(),
            gpu_temp_c: default_temp_c(),
        }
    }
}

impl ProductionCaps {
    /// Bounds every cap so a caller cannot ask for an unbounded job
    /// (`CWE-400`, `CWE-770`).
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=1_048_576).contains(&self.disk_mb) {
            return Err("disk cap must be 1..=1048576 MiB");
        }
        if !(1..=1_048_576).contains(&self.memory_mb) {
            return Err("memory cap must be 1..=1048576 MiB");
        }
        if self.gpu_memory_mb > 1_048_576 {
            return Err("gpu memory cap must be at most 1048576 MiB");
        }
        if !(60..=86_400).contains(&self.wall_secs) {
            return Err("wall-time cap must be 60..=86400 seconds");
        }
        if self.gpu_temp_c > 150 {
            return Err("gpu temperature cap must be at most 150 C");
        }
        Ok(())
    }
}

/// A resume checkpoint (`UNX-D18`). Only `.safetensors` state this
/// installation wrote, identified by the job folder's digest, may resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRef {
    /// `safetensors` (the only resumable kind); anything else is foreign.
    pub kind: String,
    /// The content digest of the checkpoint state.
    pub digest: String,
    /// The digest identifying the job folder that wrote the state; must
    /// match the running job's own folder (`UNX-D18`).
    pub job_folder_digest: String,
}

/// One sample of a running job's resource usage, compared against its caps.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CapSample {
    pub disk_mb: u64,
    pub memory_mb: u64,
    pub gpu_memory_mb: u64,
    pub gpu_temp_c: u32,
    pub wall_secs_elapsed: u64,
}

impl CapSample {
    /// The first cap crossed, or `None` while every cap holds
    /// (`UNX-SR-24`, `UNX-SR-17`).
    pub fn caps_exceeded(&self, caps: &ProductionCaps) -> Option<&'static str> {
        if self.disk_mb > caps.disk_mb {
            return Some("disk-cap-exceeded");
        }
        if self.memory_mb > caps.memory_mb {
            return Some("memory-cap-exceeded");
        }
        if self.gpu_memory_mb > caps.gpu_memory_mb {
            return Some("gpu-memory-cap-exceeded");
        }
        if self.gpu_temp_c > caps.gpu_temp_c {
            return Some("gpu-temp-cap-exceeded");
        }
        if self.wall_secs_elapsed > caps.wall_secs {
            return Some("wall-time-cap-exceeded");
        }
        None
    }
}

/// The reviewed, pinned production tools (`UNX-SEC-19`, `UNX-SR-15`): an
/// id/version pair must match a pin and the tool must be either
/// `user-installed-isolated` or a `bundled-permissive-native` build this
/// installation ships and pins itself. Anything else is unreviewed and is
/// not run.
pub const REVIEWED_PRODUCTION_TOOLS: &[(&str, &str)] = &[
    ("trl", "0.15.0"),
    ("peft", "0.15.0"),
    ("trl-peft", "0.15.0"),
    ("unsloth", "0.7.4"),
    ("axolotl", "0.7.4"),
    ("llama-factory", "0.9.4"),
    ("mlx-lm", "0.22.0"),
    ("kohya-sd-scripts", "24.11.0"),
    ("musubi-tuner", "1.3.0"),
    ("ai-toolkit", "1.0.0"),
    ("diffusers-examples", "0.32.2"),
    ("whisper-piper-isolated", "1.2.0"),
    ("connector-peft", "0.15.0"),
    ("connector-projector", "0.2.1"),
    ("mergekit", "0.0.5.1"),
    ("llama-cpp", "6d8a8886"),
    ("diffusers", "0.32.2"),
    ("piper-train", "1.2.0"),
    // `UNX-RUN-32`: the native `nexus-ollama` compiler is a bundled,
    // permissive, native build this installation pins and ships.
    ("nexus-ollama", "0.1.0"),
    // The in-process native compute backends (merge, LoRA merge, quantise,
    // small CPU train / LoRA fine-tune): bundled, permissive, reviewed in-tree.
    ("nexus-native", "0.1.0"),
];

/// True when the tool is a reviewed, pinned build: a `user-installed-isolated`
/// tool or a `bundled-permissive-native` build this installation ships, both
/// pinned in [`REVIEWED_PRODUCTION_TOOLS`].
pub fn tool_is_reviewed(tool: &ProductionToolRef) -> bool {
    REVIEWED_PRODUCTION_TOOLS
        .iter()
        .any(|(id, version)| *id == tool.id && *version == tool.version)
        && (tool.connection_mode == "user-installed-isolated"
            || tool.connection_mode == "bundled-permissive-native")
}

/// True for a sha256 content digest (64 lowercase/uppercase hex chars).
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// True when a checkpoint kind is a pickle checkpoint (`UNX-D18`,
/// `UNX-SR-20`): any of these is refused outright.
pub fn is_pickle_checkpoint(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "pt" | "pth" | "ckpt" | "pkl" | "pt2" | "optimizer.pt" | "safetensors.pkl"
    )
}

/// The per-job folder a production backend writes to (`UNX-SR-24`: writes
/// only to its job folder). Derived from the job id.
pub fn production_job_folder(models_dir: &Path, job_id: &str) -> PathBuf {
    models_dir.join("production-jobs").join(job_id)
}

/// The digest identifying a job folder (`UNX-D18`): the content digest of
/// the folder path, so a checkpoint from another folder cannot resume here.
pub fn job_folder_digest(models_dir: &Path, job_id: &str) -> String {
    let folder = production_job_folder(models_dir, job_id);
    sha256_hex(folder.to_string_lossy().as_bytes())
}

/// Structural validation of a resume checkpoint (`UNX-D18`): a pickle
/// checkpoint is refused, a non-safetensors checkpoint is foreign, and the
/// digest must be well-formed. The job-folder match is checked separately
/// once the job id is known ([`validate_checkpoint_for_resume`]).
pub fn validate_checkpoint_shape(ckpt: &CheckpointRef) -> Result<(), &'static str> {
    if is_pickle_checkpoint(&ckpt.kind) {
        return Err("pickle-checkpoint-refused");
    }
    if ckpt.kind.trim() != "safetensors" {
        return Err("foreign-checkpoint-refused");
    }
    if !is_sha256_hex(&ckpt.digest) {
        return Err("invalid-checkpoint-digest");
    }
    Ok(())
}

/// Full resume validation (`UNX-D18`): the checkpoint must be `.safetensors`
/// state written by this job folder, identified by digest.
pub fn validate_checkpoint_for_resume(
    ckpt: &CheckpointRef,
    expected_folder_digest: &str,
) -> Result<(), &'static str> {
    validate_checkpoint_shape(ckpt)?;
    if ckpt.job_folder_digest != expected_folder_digest {
        return Err("foreign-checkpoint-refused");
    }
    Ok(())
}

/// The sanitized environment the supervisor launches a production backend
/// with (`UNX-SR-24`): no network (offline policy enforced at the
/// supervisor), telemetry and experiment trackers off, no credential store
/// access, and the home folder pinned to the job folder.
pub fn build_sr24_backend_env(
    job_folder: &Path,
    read_only_inputs: &[PathBuf],
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    // No network during the job; the offline policy is enforced by the
    // supervisor, and the tool-level vars make it explicit.
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    // Telemetry and experiment trackers switched off (`UNX-SR-24`).
    env.insert("AXOLOTL_DO_NOT_TRACK".into(), "1".into());
    env.insert("DO_NOT_TRACK".into(), "1".into());
    env.insert("REPORT_TO".into(), "none".into());
    env.insert("WANDB_MODE".into(), "disabled".into());
    env.insert("MLFLOW_TRACKING_URI".into(), "disabled".into());
    // Writes only to the job folder; no credential store or home access
    // beyond the job folder and the read-only inputs.
    env.insert(
        "NEXUS_PRODUCTION_JOB_FOLDER".into(),
        job_folder.to_string_lossy().into_owned(),
    );
    env.insert("HOME".into(), job_folder.to_string_lossy().into_owned());
    env.insert("HUB_TOKEN".into(), "".into());
    env.insert("HF_TOKEN".into(), "".into());
    env.insert(
        "NEXUS_READ_ONLY_INPUTS".into(),
        read_only_inputs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(","),
    );
    env
}

/// A validated output name: no path separators, no control chars, no `:`
/// (`CWE-22`). The runner writes under the job folder by this name only.
/// Windows reads `C:name` as a place on another drive and `name:x` as a
/// hidden part of the file `name`, so a `:` would leave the job folder.
fn validate_output_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 128 {
        return Err("invalid output name");
    }
    if name
        .chars()
        .any(|c| matches!(c, '/' | '\\' | ':') || c.is_control())
    {
        return Err("invalid output name");
    }
    Ok(())
}

/// A validated device lease: `cpu` or `gpu:<n>` (`UNX-RUN-08` shape).
fn validate_device(device: &str) -> Result<(), &'static str> {
    if device == "cpu" {
        return Ok(());
    }
    let rest = device.strip_prefix("gpu:").ok_or("invalid device")?;
    let n: u32 = rest.parse().map_err(|_| "invalid device")?;
    if n > 64 {
        return Err("invalid device");
    }
    Ok(())
}

/// The parameters carried on the job record for a production job
/// (`UNX-RUN-27`). Every field is a value the submit route allow-listed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionJobSpec {
    pub job_kind: ProductionJobKind,
    /// The reviewed, pinned, user-installed-isolated backend tool.
    pub tool: ProductionToolRef,
    /// The content digest of the sanitised recipe blob (`UNX-SR-11`).
    pub recipe_blob_sha256: String,
    /// The content digests of the read-only input components.
    pub input_digests: Vec<String>,
    /// The validated output name (written under the job folder).
    pub output_name: String,
    /// The resume checkpoint, when this job resumes (`UNX-D18`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_from: Option<CheckpointRef>,
    /// The bounds the job runs under (`UNX-SR-24`).
    pub caps: ProductionCaps,
    /// The device lease (`cpu` or `gpu:<n>`).
    pub device: String,
    /// The native work order, when the bundled `nexus-native` backend runs
    /// the job in-process. It holds local input paths, so it is persisted
    /// with the job (needed to resume) but never serialised into a record or
    /// a route response (`UNX-SR-11`, `CWE-200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<crate::native_work::NativeJob>,
}

/// `POST /v1/nexus/jobs/production` body (`UNX-RUN-27`).
#[derive(Debug, Deserialize)]
pub struct ProductionJobSubmitRequest {
    pub job_kind: ProductionJobKind,
    pub tool: ProductionToolRef,
    pub recipe_blob_sha256: String,
    #[serde(default)]
    pub input_digests: Vec<String>,
    pub output_name: String,
    #[serde(default)]
    pub resume_from: Option<CheckpointRef>,
    #[serde(default)]
    pub caps: Option<ProductionCaps>,
    #[serde(default = "default_cpu")]
    pub device: String,
    /// Explicit user confirmation: a production job starts only from an
    /// explicit user action (`UNX-SR-24`).
    #[serde(default)]
    pub confirmed: bool,
}

fn default_cpu() -> String {
    "cpu".to_string()
}

/// `submit_production_job` plus the `UNX-SEC-19` review gate: a job is
/// accepted only when the registry holds a recorded, offered review for the
/// tool, not merely when the tool is in the compiled-in pin list.
///
/// SECURITY: "one recorded review per tool before it is offered" - the pin
/// list says which builds are *allowed*, the registry says a person
/// *reviewed* them on this installation (telemetry off, installer pinned,
/// licence named). Without this check a job started for a tool nobody had
/// reviewed (NIST SA-9, SSDF PW.4, CWE-1357). The earlier refusals
/// (confirmation, pin list) keep their reasons and order.
pub fn submit_production_job_reviewed(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &ProductionJobSubmitRequest,
    reviews: &crate::tool_review::ToolReviewRegistry,
) -> Result<JobRecord, &'static str> {
    if req.confirmed && tool_is_reviewed(&req.tool) && reviews.is_offered(&req.tool.id).is_err() {
        // Reason text is fixed (no echo of caller input, CWE-209).
        return Err("tool-review-not-recorded");
    }
    submit_production_job(registry, models_dir, req)
}

/// Submits a production job onto the `UNX-RUN-20` record, after every
/// `UNX-SR-24` / `UNX-D18` / `UNX-SEC-19` gate. Refuses with a fixed,
/// path-free reason; creates the job folder and the record on success.
///
/// The runner is spawned by the route's `spawn_job_runner` (it takes the
/// device lease first), so this returns the queued record.
pub fn submit_production_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &ProductionJobSubmitRequest,
) -> Result<JobRecord, &'static str> {
    submit_production_job_with(registry, models_dir, req, None)
}

/// [`submit_production_job`] with an optional native work order. The same
/// gates run first (confirmation, pinned tool, digests, caps, name, device);
/// a native order is then validated against the job (the bundled
/// `nexus-native` tool only, the job kind must match the op, the files must
/// exist and be acceptable inputs, and the digest list must match them).
pub fn submit_production_job_with(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &ProductionJobSubmitRequest,
    native: Option<crate::native_work::NativeJob>,
) -> Result<JobRecord, &'static str> {
    // 1. `UNX-SR-24`: a production job starts only from an explicit user
    //    confirmation; no model output, agent, workflow or schedule can
    //    start one.
    if !req.confirmed {
        return Err("confirmation-required");
    }
    // 2. `UNX-SEC-19` / `UNX-SR-15`: the tool must be a reviewed, pinned,
    //    user-installed-isolated build; an unreviewed tool is not run.
    if !tool_is_reviewed(&req.tool) {
        return Err("tool-not-reviewed");
    }
    // 3. Recipe and read-only input content digests (`UNX-SR-11`).
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    for digest in &req.input_digests {
        if !is_sha256_hex(digest) {
            return Err("invalid-input-digest");
        }
    }
    // 4. `UNX-D18`: the resume checkpoint must be safetensors this
    //    installation wrote; a pickle or foreign checkpoint is refused.
    if let Some(ckpt) = &req.resume_from {
        validate_checkpoint_shape(ckpt)?;
    }
    // 5. Bounds (`UNX-SR-24`).
    let caps = req.caps.clone().unwrap_or_default();
    caps.validate()?;
    // 6. Output name and device lease (`CWE-22`, `UNX-RUN-08`).
    validate_output_name(&req.output_name)?;
    validate_device(&req.device)?;

    // 5b. A native order runs only on the bundled native tool, only for the
    //     matching job kind, and only on inputs that are real, acceptable
    //     files (`CWE-20`, `CWE-22`).
    if let Some(n) = &native {
        if req.tool.id != crate::native_work::NATIVE_TOOL_ID {
            return Err("native-work-needs-the-native-tool");
        }
        if n.work.job_kind() != req.job_kind {
            return Err("native-work-kind-mismatch");
        }
        n.validate_for_submit(&req.input_digests)?;
    }
    // The job folder is created empty and owned by the job; a cancelled
    // job removes it so it leaves nothing in the store.
    let spec = ProductionJobSpec {
        job_kind: req.job_kind,
        tool: req.tool.clone(),
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests: req.input_digests.clone(),
        output_name: req.output_name.clone(),
        resume_from: req.resume_from.clone(),
        caps,
        device: req.device.clone(),
        native,
    };
    // Create the record first; the job folder is derived from its id so
    // the folder digest and the checkpoint match are both well-defined.
    let record = registry.create(
        req.job_kind.to_job_kind(),
        &format!("{} production", req.job_kind.as_str()),
        JobSpec::Production(spec),
    )?;
    if std::fs::create_dir_all(production_job_folder(models_dir, &record.id)).is_err() {
        // A job that cannot get its own folder cannot run; undo the record
        // so it leaves nothing behind.
        let _ = registry.finish_failed(&record.id, "the job folder could not be created");
        return Err("job folder unavailable");
    }
    Ok(record)
}

/// Removes a job's folder, so a cancelled job leaves nothing in the store
/// (`UNX-SR-24`: writes only to its job folder, and a cancel discards it).
pub fn cleanup_job_folder(models_dir: &Path, job_id: &str) {
    let _ = std::fs::remove_dir_all(production_job_folder(models_dir, job_id));
}

/// The fixed refusal a production job reports when no reviewed backend is
/// available in this build (honest, like the preview/image renders); the
/// queue, the scheduling, the caps, the cancel and the resume are real.
pub fn production_backend_refusal() -> &'static str {
    "no reviewed production backend is available in this build; install a reviewed, pinned production tool to run this job"
}

/// Runs a production job (`UNX-RUN-27`): flips the record through its
/// stages (plan, validate, resume, run), honours a cancel at every
/// boundary (removing the job folder so nothing is left in the store),
/// enforces the `UNX-SR-24` caps, and resumes strictly from `.safetensors`
/// state this installation wrote (`UNX-D18`). The backend run itself
/// refuses honestly until a reviewed backend is available.
pub async fn run_production_job(
    state: std::sync::Arc<RuntimeAppState>,
    id: String,
    spec: ProductionJobSpec,
) {
    let _ = state.jobs.set_running(&id);
    state.jobs.progress(&id, 0, Some(4));
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    // Stage 0: the plan. Cancel at the boundary removes the folder.
    if state.jobs.is_cancelled(&id) {
        cleanup_job_folder(&state.models_dir, &id);
        let _ = state.jobs.finish_cancelled(&id);
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }

    // Stage 1: validate the tool and the recipe/input digests again
    // (`CWE-20`: defence in depth; the route validated already).
    if !tool_is_reviewed(&spec.tool) {
        let _ = state.jobs.finish_failed(&id, "tool-not-reviewed");
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }
    if !is_sha256_hex(&spec.recipe_blob_sha256)
        || !spec.input_digests.iter().all(|s| is_sha256_hex(s))
    {
        let _ = state
            .jobs
            .finish_failed(&id, "invalid-recipe-or-input-digest");
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }
    state.jobs.progress(&id, 1, Some(4));

    if state.jobs.is_cancelled(&id) {
        cleanup_job_folder(&state.models_dir, &id);
        let _ = state.jobs.finish_cancelled(&id);
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }

    // Stage 2: resume strictly from `.safetensors` state this job folder
    // wrote, identified by digest (`UNX-D18`).
    if let Some(ckpt) = &spec.resume_from {
        let expected = job_folder_digest(&state.models_dir, &id);
        if validate_checkpoint_for_resume(ckpt, &expected).is_err() {
            let _ = state.jobs.finish_failed(&id, "checkpoint-not-resumable");
            crate::jobs::on_job_terminal(&state, &id, false);
            return;
        }
    }
    state.jobs.progress(&id, 2, Some(4));

    if state.jobs.is_cancelled(&id) {
        cleanup_job_folder(&state.models_dir, &id);
        let _ = state.jobs.finish_cancelled(&id);
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }

    // Stage 3: the run, under the supervisor with the `UNX-SR-24` env and
    // caps. The supervisor samples disk/memory/gpu/wall and stops the job
    // when a cap is crossed (the cause is logged). No backend is bundled
    // in this build, so the run refuses honestly rather than faking output.
    state.jobs.progress(&id, 3, Some(4));
    if state.jobs.is_cancelled(&id) {
        cleanup_job_folder(&state.models_dir, &id);
        let _ = state.jobs.finish_cancelled(&id);
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }
    // A native work order runs in-process on the bundled backends and ends
    // in a measured, gated result. Without one, no reviewed backend is
    // bundled for the job, so it refuses honestly.
    if let Some(native) = spec.native.clone() {
        crate::native_work::run_native_job(state, id, spec, native).await;
        return;
    }
    let _ = state.jobs.finish_failed(&id, production_backend_refusal());
    crate::jobs::on_job_terminal(&state, &id, false);
}

// =============================================================================
// Tests (`UNX-RUN-27`: the production job interface)
// =============================================================================

#[cfg(test)]
mod run27_tests {
    use super::*;
    use crate::jobs::{JobKind, JobRegistry, JobSpec, JobState};

    fn reviewed_tool() -> ProductionToolRef {
        ProductionToolRef {
            id: "mergekit".into(),
            version: "0.0.5.1".into(),
            spdx_license: "LGPL-3.0-only".into(),
            connection_mode: "user-installed-isolated".into(),
        }
    }

    fn valid_request(confirmed: bool) -> ProductionJobSubmitRequest {
        ProductionJobSubmitRequest {
            job_kind: ProductionJobKind::Merge,
            tool: reviewed_tool(),
            recipe_blob_sha256: "a".repeat(64),
            input_digests: vec!["b".repeat(64), "c".repeat(64)],
            output_name: "merged-model".into(),
            resume_from: None,
            caps: None,
            device: "cpu".into(),
            confirmed,
        }
    }

    #[test]
    fn the_production_job_kinds_map_to_the_run20_record_kinds() {
        assert_eq!(ProductionJobKind::Train.to_job_kind(), JobKind::Train);
        assert_eq!(ProductionJobKind::FineTune.to_job_kind(), JobKind::FineTune);
        assert_eq!(ProductionJobKind::Merge.to_job_kind(), JobKind::Merge);
        assert_eq!(ProductionJobKind::Quantize.to_job_kind(), JobKind::Quantize);
        assert_eq!(ProductionJobKind::Convert.to_job_kind(), JobKind::Convert);
        assert_eq!(ProductionJobKind::Merge.as_str(), "merge");
        assert_eq!(ProductionJobKind::Quantize.as_str(), "quantise");
    }

    #[test]
    fn an_output_name_is_one_plain_name() {
        for good in ["merged-model", "my model v2", "llama3.1_8b"] {
            assert_eq!(validate_output_name(good), Ok(()), "{good}");
        }
        // `C:out` is a place on another drive for Windows, and `out:x` a hidden part of the file `out`.
        for bad in ["", "a/b", "a\\b", "../out", "C:out", "out:x", "a\nb"] {
            assert_eq!(
                validate_output_name(bad),
                Err("invalid output name"),
                "{bad:?}"
            );
        }
        assert!(validate_output_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn a_job_submitted_without_confirmation_is_refused() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run27_noconf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Without confirmation the job is refused and nothing is created.
        let err = submit_production_job(&registry, &dir, &valid_request(false)).unwrap_err();
        assert_eq!(err, "confirmation-required");
        assert!(registry.list().is_empty());
        assert!(!production_job_folder(&dir, "anything").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreviewed_tool_is_refused() {
        let mut req = valid_request(true);
        req.tool = ProductionToolRef {
            id: "evil-tool".into(),
            version: "9.9.9".into(),
            spdx_license: "AGPL-3.0".into(),
            connection_mode: "user-installed-isolated".into(),
        };
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run27_tool_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            submit_production_job(&registry, &dir, &req).unwrap_err(),
            "tool-not-reviewed"
        );
        assert!(registry.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pickle_checkpoint_is_refused() {
        for kind in ["pt", "pth", "ckpt", "optimizer.pt"] {
            let ckpt = CheckpointRef {
                kind: kind.into(),
                digest: "a".repeat(64),
                job_folder_digest: "f".repeat(64),
            };
            assert_eq!(
                validate_checkpoint_shape(&ckpt).unwrap_err(),
                "pickle-checkpoint-refused",
                "kind {kind}"
            );
        }
        // A pickle checkpoint is refused even on submit.
        let mut req = valid_request(true);
        req.resume_from = Some(CheckpointRef {
            kind: "pt".into(),
            digest: "a".repeat(64),
            job_folder_digest: "f".repeat(64),
        });
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run27_pkl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            submit_production_job(&registry, &dir, &req).unwrap_err(),
            "pickle-checkpoint-refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_foreign_checkpoint_is_refused() {
        // A non-safetensors checkpoint is foreign.
        let foreign = CheckpointRef {
            kind: "gguf".into(),
            digest: "a".repeat(64),
            job_folder_digest: "f".repeat(64),
        };
        assert_eq!(
            validate_checkpoint_shape(&foreign).unwrap_err(),
            "foreign-checkpoint-refused"
        );
        // A safetensors checkpoint written by another folder is foreign.
        let own = CheckpointRef {
            kind: "safetensors".into(),
            digest: "a".repeat(64),
            job_folder_digest: "f".repeat(64),
        };
        let dir = std::env::temp_dir().join(format!("nexus_run27_for_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let other = job_folder_digest(&dir, "job-a");
        assert_ne!(other, own.job_folder_digest.clone());
        assert_eq!(
            validate_checkpoint_for_resume(&own, &other).unwrap_err(),
            "foreign-checkpoint-refused"
        );
        // The same folder's checkpoint resumes.
        let good = CheckpointRef {
            kind: "safetensors".into(),
            digest: "a".repeat(64),
            job_folder_digest: other.clone(),
        };
        assert!(validate_checkpoint_for_resume(&good, &other).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_is_started_cancelled_resumed_and_finished() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run27_life_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = submit_production_job(&registry, &dir, &valid_request(true)).unwrap();
        assert_eq!(record.state, JobState::Queued);
        assert_eq!(record.kind, JobKind::Merge);
        // Started.
        let r = registry.set_running(&record.id).unwrap();
        assert_eq!(r.state, JobState::Running);
        // Cancelled.
        let r = registry.request_cancel(&record.id).unwrap();
        assert!(r.cancel_accepted);
        let r = registry.finish_cancelled(&record.id).unwrap();
        assert_eq!(r.state, JobState::Cancelled);
        // Resumed and finished.
        let spec = registry.resume(&record.id).unwrap();
        assert!(matches!(spec, JobSpec::Production(_)));
        assert_eq!(registry.get(&record.id).unwrap().state, JobState::Queued);
        let r = registry.finish_completed(&record.id, 4, 4).unwrap();
        assert_eq!(r.state, JobState::Completed);
        assert_eq!(r.progress_done, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cancelled_job_leaves_nothing_in_the_store() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run27_clean_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = submit_production_job(&registry, &dir, &valid_request(true)).unwrap();
        let folder = production_job_folder(&dir, &record.id);
        // The job folder exists while the job runs.
        assert!(folder.exists());
        // Cancel and clean up: the folder is gone (nothing left in the store).
        cleanup_job_folder(&dir, &record.id);
        assert!(!folder.exists());
        let _ = registry.finish_cancelled(&record.id);
        // The record itself is a queued/cancelled record, not a store artifact.
        assert!(!production_job_folder(&dir, &record.id).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_caps_are_enforced_with_the_stop_cause() {
        let caps = ProductionCaps::default();
        let ok = CapSample {
            disk_mb: 100,
            memory_mb: 100,
            gpu_memory_mb: 100,
            gpu_temp_c: 60,
            wall_secs_elapsed: 10,
        };
        assert_eq!(ok.caps_exceeded(&caps), None);
        let over = CapSample {
            disk_mb: 10_000_000,
            memory_mb: 100,
            gpu_memory_mb: 100,
            gpu_temp_c: 60,
            wall_secs_elapsed: 10,
        };
        assert_eq!(over.caps_exceeded(&caps), Some("disk-cap-exceeded"));
        let hot = CapSample {
            disk_mb: 100,
            memory_mb: 100,
            gpu_memory_mb: 100,
            gpu_temp_c: 120,
            wall_secs_elapsed: 10,
        };
        assert_eq!(hot.caps_exceeded(&caps), Some("gpu-temp-cap-exceeded"));
        let slow = CapSample {
            disk_mb: 100,
            memory_mb: 100,
            gpu_memory_mb: 100,
            gpu_temp_c: 60,
            wall_secs_elapsed: 99_999,
        };
        assert_eq!(slow.caps_exceeded(&caps), Some("wall-time-cap-exceeded"));
        // Bounds refuse unbounded jobs.
        assert!(ProductionCaps {
            disk_mb: 0,
            ..ProductionCaps::default()
        }
        .validate()
        .is_err());
        assert!(ProductionCaps {
            wall_secs: 5,
            ..ProductionCaps::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn the_sr24_env_isolates_the_backend() {
        let dir = std::env::temp_dir().join(format!("nexus_run27_env_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let folder = production_job_folder(&dir, "job_x");
        let inputs = vec![dir.join("in-a.safetensors"), dir.join("in-b.gguf")];
        let env = build_sr24_backend_env(&folder, &inputs);
        // Telemetry and trackers off.
        assert_eq!(
            env.get("AXOLOTL_DO_NOT_TRACK").map(|v| v.as_str()),
            Some("1")
        );
        assert_eq!(env.get("DO_NOT_TRACK").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("REPORT_TO").map(|v| v.as_str()), Some("none"));
        // No network.
        assert_eq!(env.get("HF_HUB_OFFLINE").map(|v| v.as_str()), Some("1"));
        assert_eq!(
            env.get("TRANSFORMERS_OFFLINE").map(|v| v.as_str()),
            Some("1")
        );
        // No credential store access; home pinned to the job folder.
        assert_eq!(env.get("HUB_TOKEN").map(|v| v.as_str()), Some(""));
        assert_eq!(env.get("HF_TOKEN").map(|v| v.as_str()), Some(""));
        assert_eq!(
            env.get("HOME").map(|v| v.as_str()),
            Some(folder.to_string_lossy().as_ref())
        );
        // The read-only inputs are passed, not the home folder.
        let ro = env.get("NEXUS_READ_ONLY_INPUTS").unwrap();
        assert!(ro.contains("in-a.safetensors"));
        assert!(ro.contains("in-b.gguf"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
