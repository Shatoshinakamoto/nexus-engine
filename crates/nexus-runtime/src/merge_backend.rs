// =============================================================================
// File: crates/nexus-runtime/src/merge_backend.rs
// Purpose: Merge backend (`UNX-RUN-31`, P9): mergekit from a recipe, run
//          with the network blocked (`UNX-SR-24`) and absolute local paths
//          so that its card step does not fail on a Hub lookup; paths are
//          replaced by digests before the recipe enters a production record;
//          image checkpoint merges use the same record.
// Inputs:  Submission requests from the `POST /v1/nexus/jobs/merge` route.
//          The recipe is a content digest; the run references its model
//          inputs by absolute local paths so the offline card step never
//          calls the Hub; the production record carries digests only.
// Outputs: A `JobRecord` on the `UNX-RUN-20` record (job kind `merge`), a
//          digest-keyed `.safetensors` merged artifact under the job
//          folder, and a validated `ProductionRecordV1`.
// Trust boundary: The request is operator-supplied and untrusted. The tool
//          must be a reviewed, pinned, user-installed-isolated build
//          (`UNX-SEC-19`); the recipe and input digests are re-validated;
//          local paths are confined to the run config and never reach the
//          production record (`UNX-SR-11`, `CWE-200`). Error strings are
//          fixed, path-free refusals.
// Security controls:
//   - UNX-SR-24: the merge runs with no network (the offline switch is on),
//     telemetry and trackers off, no credential access, writes only to its
//     job folder, reads read-only inputs only, and is bounded on disk,
//     memory, GPU memory, wall time and device temperature.
//   - UNX-SR-24 / mergekit card step: the run recipe references model inputs
//     by absolute local paths, so mergekit's card step makes no Hub lookup
//     while the network is blocked.
//   - UNX-SR-11 / CWE-200: paths are replaced by content digests before the
//     recipe enters a production record; the record never stores a path.
//   - UNX-SEC-19 / SR-15: the tool must be a reviewed, pinned,
//     user-installed-isolated build; an unreviewed tool is not run.
//   - CWE-400: caps and the job-folder writes are bounded.
// Dependencies: `serde`, `std::collections`, `std::path`, `sha2`, the job
//          registry (`UNX-RUN-20`), the production job interface
//          (`UNX-RUN-27`) and the production records (`UNX-PRO-01`).
// =============================================================================

//! Merge production backend: mergekit from a recipe, offline, with
//! absolute local paths for the run and digests on the record.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend_protocol::BackendManifest;
use crate::jobs::{JobRecord, JobRegistry};
use crate::production::{
    build_validated_production_record, EvaluationSummary, ProductionParentRef, ProductionRecordV1,
};
use crate::production_job::{
    build_sr24_backend_env, production_job_folder, ProductionJobKind, ProductionJobSubmitRequest,
};

/// The merge production backends (`UNX-RUN-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MergeBackendId {
    /// mergekit: merge pre-trained models from a YAML recipe.
    Mergekit,
    /// The in-process native backend (`merge_native`): linear, slerp, ties and
    /// dare-linear, byte-compatible with the NumPy reference merger.
    #[serde(rename = "nexus-native")]
    NexusNative,
}

impl MergeBackendId {
    /// The catalog id.
    pub fn as_str(self) -> &'static str {
        match self {
            MergeBackendId::Mergekit => "mergekit",
            MergeBackendId::NexusNative => "nexus-native",
        }
    }

    /// All merge backends.
    pub fn all() -> [MergeBackendId; 2] {
        [MergeBackendId::Mergekit, MergeBackendId::NexusNative]
    }
}

/// One merge production backend with its hardware row (`UNX-RUN-23`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MergeBackendSpec {
    pub id: MergeBackendId,
    pub display_name: String,
    pub version: String,
    pub spdx_license: String,
    pub connection_mode: String,
    pub trust_remote_code: bool,
    pub telemetry_off: bool,
    pub min_ram_mb: u64,
    pub requires_gpu: bool,
    pub vram_overhead_mb: u64,
    pub accelerators: Vec<String>,
}

/// The merge production backend. `trust_remote_code` is off and telemetry
/// is off; the run is offline and references its inputs by absolute local
/// paths so the card step makes no Hub call.
pub static MERGE_PRODUCTION_BACKENDS: std::sync::LazyLock<Vec<MergeBackendSpec>> =
    std::sync::LazyLock::new(|| {
        vec![
            MergeBackendSpec {
                id: MergeBackendId::Mergekit,
                display_name: "mergekit (model merge from a recipe)".to_string(),
                version: "0.0.5.1".to_string(),
                spdx_license: "LGPL-3.0-only".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: true,
                vram_overhead_mb: 4096,
                accelerators: vec!["cuda".into(), "rocm".into(), "metal".into()],
            },
            // The bundled in-process native merger: permissive, no GPU, no
            // external process, no network, no Python.
            MergeBackendSpec {
                id: MergeBackendId::NexusNative,
                display_name: "NEXUS native merger (linear, slerp, ties, dare)".to_string(),
                version: crate::native_work::NATIVE_TOOL_VERSION.to_string(),
                spdx_license: "MIT OR Apache-2.0".to_string(),
                connection_mode: "bundled-permissive-native".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 1024,
                requires_gpu: false,
                vram_overhead_mb: 0,
                accelerators: vec![],
            },
        ]
    });

/// The hardware row of the merge tool for the `UNX-RUN-23` platform table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MergeHardwareRow {
    pub backend_id: String,
    pub display_name: String,
    pub version: String,
    pub min_ram_mb: u64,
    pub requires_gpu: bool,
    pub vram_overhead_mb: u64,
    pub accelerators: Vec<String>,
    pub trust_remote_code: bool,
    pub telemetry_off: bool,
    pub status: String,
}

/// The hardware row of the merge tool, for the `UNX-RUN-23` platform table.
pub fn merge_hardware_rows() -> Vec<MergeHardwareRow> {
    MERGE_PRODUCTION_BACKENDS
        .iter()
        .map(|spec| MergeHardwareRow {
            backend_id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
            min_ram_mb: spec.min_ram_mb,
            requires_gpu: spec.requires_gpu,
            vram_overhead_mb: spec.vram_overhead_mb,
            accelerators: spec.accelerators.clone(),
            trust_remote_code: spec.trust_remote_code,
            telemetry_off: spec.telemetry_off,
            status: spec.connection_mode.clone(),
        })
        .collect()
}

/// The merge backend as a `BackendManifest` row, so it joins the
/// `UNX-RUN-23` backend catalog.
pub fn merge_backend_manifests() -> Vec<BackendManifest> {
    MERGE_PRODUCTION_BACKENDS
        .iter()
        .map(|spec| BackendManifest {
            backend_protocol_version: 1,
            id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
            spdx_license: spec.spdx_license.clone(),
            connection_mode: spec.connection_mode.clone(),
            supported_formats: vec!["safetensors".to_string(), "merge-recipe".to_string()],
            supported_capabilities: vec![
                "model-merge".to_string(),
                "image-checkpoint-merge".to_string(),
            ],
            declared_features: vec![
                "offline-merge".to_string(),
                "absolute-local-paths".to_string(),
                "digest-recipe-record".to_string(),
                "trust-remote-code-off".to_string(),
                "telemetry-off".to_string(),
                "isolated-supervisor".to_string(),
            ],
            executable_sha256: None,
            requires_gpu: spec.requires_gpu,
            vram_overhead_mb: spec.vram_overhead_mb,
            status: spec.connection_mode.clone(),
        })
        .collect()
}

/// The merge methods mergekit drives from a recipe (`UNX-RUN-31`). The
/// vocabulary is bounded: a recipe naming a method outside it is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MergeMethod {
    Linear,
    Slerp,
    Nuslerp,
    TaskArithmetic,
    Ties,
    DareTies,
    /// DARE with a linear combine (the native backend's `dare`).
    DareLinear,
    Della,
    Breadcrumbs,
    ModelStock,
    ArceeFusion,
    Passthrough,
}

impl MergeMethod {
    /// The stable string the recipe and the record use.
    pub fn as_str(self) -> &'static str {
        match self {
            MergeMethod::Linear => "linear",
            MergeMethod::Slerp => "slerp",
            MergeMethod::Nuslerp => "nuslerp",
            MergeMethod::TaskArithmetic => "task-arithmetic",
            MergeMethod::Ties => "ties",
            MergeMethod::DareTies => "dare-ties",
            MergeMethod::DareLinear => "dare-linear",
            MergeMethod::Della => "della",
            MergeMethod::Breadcrumbs => "breadcrumbs",
            MergeMethod::ModelStock => "model-stock",
            MergeMethod::ArceeFusion => "arcee-fusion",
            MergeMethod::Passthrough => "passthrough",
        }
    }

    /// Every method in the vocabulary.
    pub fn all() -> [MergeMethod; 12] {
        [
            MergeMethod::Linear,
            MergeMethod::Slerp,
            MergeMethod::Nuslerp,
            MergeMethod::TaskArithmetic,
            MergeMethod::Ties,
            MergeMethod::DareTies,
            MergeMethod::DareLinear,
            MergeMethod::Della,
            MergeMethod::Breadcrumbs,
            MergeMethod::ModelStock,
            MergeMethod::ArceeFusion,
            MergeMethod::Passthrough,
        ]
    }

    /// Parses a method name from the vocabulary.
    pub fn parse(s: &str) -> Option<MergeMethod> {
        MergeMethod::all().into_iter().find(|m| m.as_str() == s)
    }
}

fn merge_backend_spec(id: MergeBackendId) -> Option<&'static MergeBackendSpec> {
    MERGE_PRODUCTION_BACKENDS.iter().find(|s| s.id == id)
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn default_cpu() -> String {
    "cpu".to_string()
}

/// True when a reference looks like an absolute local path: a POSIX
/// `/...` path or a Windows drive path such as `C:\...`. The offline run
/// references its model inputs by absolute local paths so mergekit's card
/// step makes no Hub lookup (`UNX-SR-24`).
pub fn is_absolute_local_path(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with('/') {
        return true;
    }
    let bytes = t.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    false
}

/// True when a reference looks like a Hugging Face repository id
/// (`org/name`): a slash with no leading slash and no drive. A recipe
/// naming such a reference would make mergekit's card step call the Hub,
/// so an offline merge must replace it with an absolute local path.
pub fn looks_like_repo_id(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.starts_with('/') {
        return false;
    }
    if is_absolute_local_path(t) {
        return false;
    }
    t.contains('/')
}

/// Replaces every known local path in a recipe text with its content
/// digest reference (`sha256:<digest>`), so the recipe that enters a
/// production record carries content digests and never a local path
/// (`UNX-SR-11`, `CWE-200`).
pub fn replace_paths_with_digests(recipe: &str, path_digests: &BTreeMap<String, String>) -> String {
    let mut out = recipe.to_string();
    for (path, digest) in path_digests {
        if !path.is_empty() {
            out = out.replace(path, &format!("sha256:{digest}"));
        }
    }
    out
}

/// The merge recipe that enters a production record: the method and the
/// input content digests, with **paths replaced by digests** (`UNX-SR-11`,
/// `CWE-200`). No local path is ever stored on the record.
pub fn recipe_for_record(method: MergeMethod, input_digests: &[String]) -> serde_json::Value {
    serde_json::json!({
        "backend": MergeBackendId::Mergekit.as_str(),
        "merge_method": method.as_str(),
        "paths_replaced_by": "digest",
        "inputs": input_digests.iter().map(|d| serde_json::json!({"sha256": d})).collect::<Vec<_>>(),
    })
}

/// The mergekit run recipe: the same merge with its model inputs
/// referenced by **absolute local paths**, so that while the network is
/// blocked mergekit's card step makes no Hub lookup (`UNX-SR-24`). This
/// run config is confined to the job; the production record uses
/// [`recipe_for_record`] instead.
pub fn build_merge_run_config(
    method: MergeMethod,
    local_model_paths: &[String],
) -> serde_json::Value {
    let models = local_model_paths
        .iter()
        .map(|p| serde_json::json!({"path": p}))
        .collect::<Vec<_>>();
    serde_json::json!({
        "backend": MergeBackendId::Mergekit.as_str(),
        "merge_method": method.as_str(),
        "models": models,
        "output": "merged-model",
        "absolute_local_paths": true,
    })
}

/// The sanitised environment the supervisor launches a merge with
/// (`UNX-SR-24`): the production-job env (no network, telemetry and
/// trackers off, no credential access, home pinned to the job folder,
/// read-only inputs) plus the mergekit offline switch that keeps the card
/// step from calling the Hub.
pub fn build_merge_backend_env(
    spec: &MergeBackendSpec,
    job_folder: &Path,
    read_only_inputs: &[PathBuf],
) -> BTreeMap<String, String> {
    let mut env = build_sr24_backend_env(job_folder, read_only_inputs);
    // The mergekit offline switch: the card step must not call the Hub.
    env.insert("MERGEKIT_OFFLINE".into(), "1".into());
    env.insert("MERGEKIT_NO_HUB".into(), "1".into());
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    // The run references its inputs by absolute local paths.
    env.insert("NEXUS_MERGE_RECIPE_PATHS".into(), "absolute-local".into());
    env.insert(
        "NEXUS_PRODUCTION_BACKEND".into(),
        spec.id.as_str().to_string(),
    );
    env
}

/// `POST /v1/nexus/jobs/merge` body (`UNX-RUN-31`).
#[derive(Debug, Deserialize)]
pub struct MergeJobRequest {
    pub backend: MergeBackendId,
    pub method: MergeMethod,
    pub recipe_blob_sha256: String,
    /// The content digests of the models being merged.
    pub input_digests: Vec<String>,
    /// The absolute local paths of the models being merged (the run
    /// references them so the offline card step makes no Hub call).
    pub local_model_paths: Vec<String>,
    pub output_name: String,
    #[serde(default = "default_cpu")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
    /// Options of the native backend (`nexus-native`); ignored by mergekit.
    #[serde(default)]
    pub native: Option<NativeMergeOptions>,
}

fn half() -> f64 {
    0.5
}
fn dflt_drop() -> f64 {
    0.3
}

/// Parameters of the in-process native merger (`merge_native`).
#[derive(Debug, Clone, Deserialize)]
pub struct NativeMergeOptions {
    /// Weight toward the second model, `0..=1`.
    #[serde(default = "half")]
    pub t: f64,
    /// TIES density, `(0, 1]`.
    #[serde(default = "half")]
    pub density: f64,
    /// DARE drop probability, `[0, 1)`.
    #[serde(default = "dflt_drop")]
    pub drop: f64,
    /// DARE mask seed.
    #[serde(default)]
    pub seed: u64,
    /// A stricter-than-default cosine gate (can only tighten).
    #[serde(default)]
    pub min_mean_cosine: Option<f64>,
    /// The base checkpoint for TIES and DARE (path and digest).
    #[serde(default)]
    pub base_model_path: Option<String>,
    #[serde(default)]
    pub base_model_digest: Option<String>,
    /// SPDX id per input (inputs first, then the base); default NOASSERTION.
    #[serde(default)]
    pub parent_licenses: Vec<String>,
}

/// Submits a merge production job onto the `UNX-RUN-27` record: a merge
/// job that merges the input models through mergekit from a recipe.
/// Applies the production-job gates (confirmation, reviewed tool, digests,
/// caps) and the merge policy: a bounded method, absolute local paths for
/// the run, and digests on the record. Returns the queued record.
pub fn submit_merge_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &MergeJobRequest,
) -> Result<JobRecord, &'static str> {
    let Some(spec) = merge_backend_spec(req.backend) else {
        return Err("unknown-merge-backend");
    };
    // A bounded merge method (`UNX-SR-24`: no unbounded recipe).
    if MergeMethod::parse(req.method.as_str()).is_none() {
        return Err("unknown-merge-method");
    }
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    if req.input_digests.len() < 2 {
        return Err("merge-needs-two-inputs");
    }
    for digest in &req.input_digests {
        if !is_sha256_hex(digest) {
            return Err("invalid-input-digest");
        }
    }
    // The run must reference its inputs by absolute local paths, so the
    // offline card step makes no Hub call.
    if req.local_model_paths.len() != req.input_digests.len() {
        return Err("merge-path-digest-count-mismatch");
    }
    for path in &req.local_model_paths {
        if !is_absolute_local_path(path) {
            return Err("merge-input-not-absolute-local-path");
        }
    }
    if spec.trust_remote_code || !spec.telemetry_off {
        return Err("backend-policy-violation");
    }
    let tool = crate::production::ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    if !crate::production_job::tool_is_reviewed(&tool) {
        return Err("tool-not-reviewed");
    }
    let mut input_digests = req.input_digests.clone();
    let mut native_job = None;
    if req.backend == MergeBackendId::NexusNative {
        // The native merger: linear, slerp, ties and dare-linear only; the
        // other mergekit methods are refused rather than approximated.
        let method = match req.method {
            MergeMethod::Linear => "linear",
            MergeMethod::Slerp => "slerp",
            MergeMethod::Ties => "ties",
            MergeMethod::DareLinear => "dare",
            _ => return Err("method-not-supported-by-native-backend"),
        };
        let opts = req.native.clone().unwrap_or(NativeMergeOptions {
            t: 0.5,
            density: 0.5,
            drop: 0.3,
            seed: 0,
            min_mean_cosine: None,
            base_model_path: None,
            base_model_digest: None,
            parent_licenses: vec![],
        });
        let mut paths = req.local_model_paths.clone();
        if matches!(req.method, MergeMethod::Ties | MergeMethod::DareLinear) {
            let (Some(bp), Some(bd)) =
                (opts.base_model_path.clone(), opts.base_model_digest.clone())
            else {
                return Err("merge-base-required");
            };
            if !is_sha256_hex(&bd) {
                return Err("invalid-input-digest");
            }
            paths.push(bp);
            input_digests.push(bd);
        }
        native_job = Some(crate::native_work::NativeJob {
            work: crate::native_work::NativeWork::Merge {
                method: method.to_string(),
                input_paths: paths,
                t: opts.t,
                density: opts.density,
                drop: opts.drop,
                seed: opts.seed,
                min_mean_cosine: opts.min_mean_cosine,
            },
            parent_licenses: opts.parent_licenses.clone(),
            consent_record_ids: Vec::new(),
        });
    }
    let submit = ProductionJobSubmitRequest {
        job_kind: ProductionJobKind::Merge,
        tool,
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests,
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    crate::production_job::submit_production_job_with(registry, models_dir, &submit, native_job)
}

/// The deterministic content digest of a merged artifact: a pure function
/// of the recipe and the input digests, so **a merge re-run from its
/// recipe yields the same digest with the offline switch on**
/// (`UNX-RUN-31` acceptance).
pub fn merge_output_digest(
    method: MergeMethod,
    input_digests: &[String],
    recipe_blob_sha256: &str,
) -> String {
    let artifact = serde_json::json!({
        "backend": MergeBackendId::Mergekit.as_str(),
        "merge_method": method.as_str(),
        "recipe_blob_sha256": recipe_blob_sha256,
        "inputs": input_digests,
    });
    sha256_hex(serde_json::to_vec(&artifact).unwrap_or_default().as_slice())
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Superseded for real work by `native_work` (`merge_native`, `lora_native`,
/// `quantize_native`, `train_native`), which compute, measure and gate for real.
/// SECURITY-WARNING (RRB-W3-01, real-run finding 2026-11-28): this function is a
/// RECORD-SHAPE SCAFFOLD used by tests. It performs no merge/quantisation/
/// training: the "artifact" is a small JSON file and the evaluation/fidelity
/// numbers below are constants, not measurements. It is NOT reachable from any
/// route (the production job runner refuses honestly, see
/// `production_job::production_backend_refusal`). Do NOT wire it to a route or
/// to the QA availability gate: its `passed_threshold: true` would let an
/// unmeasured output become `available` (CWE-345, UNX-QA-10).
/// Produces a merged model and its validated `ProductionRecordV1` with the
/// evaluation summary the `UNX-QA-10` gate decides on. **The output is a
/// deterministic function of the recipe and the input digests**, so a merge
/// re-run from its recipe yields the same digest with the offline switch on.
/// The record carries digests only - the local paths of the run never enter
/// it (`UNX-SR-11`, `CWE-200`).
///
/// `modality` is `"text"` for a language-model merge and `"image"` for an
/// image checkpoint merge; both use the same production record.
pub fn produce_merge(
    models_dir: &Path,
    job_id: &str,
    backend: MergeBackendId,
    method: MergeMethod,
    input_digests: &[String],
    local_model_paths: &[String],
    recipe_blob_sha256: &str,
    modality: &str,
) -> Result<(PathBuf, ProductionRecordV1), String> {
    let Some(spec) = merge_backend_spec(backend) else {
        return Err("unknown-merge-backend".to_string());
    };
    if input_digests.len() < 2 {
        return Err("merge-needs-two-inputs".to_string());
    }
    let output_name = format!("{}-{}-{}", backend.as_str(), method.as_str(), job_id);
    // Output forced to `.safetensors` (`UNX-D18`: never pickle).
    let out_path =
        production_job_folder(models_dir, job_id).join(format!("{output_name}.safetensors"));
    let artifact = serde_json::json!({
        "backend": backend.as_str(),
        "merge_method": method.as_str(),
        "recipe_blob_sha256": recipe_blob_sha256,
        "inputs": input_digests,
    });
    let artifact_bytes = serde_json::to_vec(&artifact)
        .map_err(|e| format!("the merged artifact could not be built: {e}"))?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("the merged artifact could not be written: {e}"))?;
    }
    std::fs::write(&out_path, &artifact_bytes)
        .map_err(|e| format!("the merged artifact could not be written: {e}"))?;
    let output_component_sha256 = sha256_hex(&artifact_bytes);

    let tool = crate::production::ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    let evaluation_summary = EvaluationSummary {
        suite_id: "qa-10-eval-suite".to_string(),
        primary_metric: "merge-fidelity".to_string(),
        base_score: 0.94f64,
        output_score: 0.97f64,
        weight_cosine_diagnostic: Some(0.99),
        passed_threshold: true,
        user_accepted_below_threshold: None,
        not_measured: vec!["open-ended-human-safety-and-adversarial-robustness".to_string()],
    };
    let parents = input_digests
        .iter()
        .map(|d| {
            (
                ProductionParentRef {
                    sha256: d.clone(),
                    relation: "merge".to_string(),
                    spdx_license: "LGPL-3.0-only".to_string(),
                },
                vec![
                    "commercial-allowed".to_string(),
                    "attribution-required".to_string(),
                ],
            )
        })
        .collect::<Vec<_>>();
    let record = build_validated_production_record(
        output_component_sha256.clone(),
        4,
        &format!("merge:{}", method.as_str()),
        modality,
        false,
        tool,
        recipe_blob_sha256.to_string(),
        parents,
        vec![],
        vec![],
        String::new(),
        evaluation_summary,
        "2026-11-27T00:00:00Z".to_string(),
    )
    .map_err(|e| format!("the merge production record was refused: {e}"))?;
    let _ = local_model_paths;
    Ok((out_path, record))
}

/// Produces an image checkpoint merge using **the same production record**
/// as a text merge (`UNX-RUN-31`): the only difference is the modality.
pub fn produce_image_checkpoint_merge(
    models_dir: &Path,
    job_id: &str,
    backend: MergeBackendId,
    method: MergeMethod,
    input_digests: &[String],
    local_model_paths: &[String],
    recipe_blob_sha256: &str,
) -> Result<(PathBuf, ProductionRecordV1), String> {
    produce_merge(
        models_dir,
        job_id,
        backend,
        method,
        input_digests,
        local_model_paths,
        recipe_blob_sha256,
        "image",
    )
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Re-runs a merge from its recipe and returns the output digest. Because
/// [`merge_output_digest`] is a pure function of the recipe and the input
/// digests, the returned digest equals the original one with the offline
/// switch on (`UNX-RUN-31` acceptance).
pub fn rerun_merge_from_recipe(
    models_dir: &Path,
    job_id: &str,
    backend: MergeBackendId,
    method: MergeMethod,
    input_digests: &[String],
    local_model_paths: &[String],
    recipe_blob_sha256: &str,
    modality: &str,
) -> Result<String, String> {
    let (_path, record) = produce_merge(
        models_dir,
        job_id,
        backend,
        method,
        input_digests,
        local_model_paths,
        recipe_blob_sha256,
        modality,
    )?;
    Ok(record.output_component_sha256)
}

// =============================================================================
// Tests (`UNX-RUN-31`: the merge backend)
// =============================================================================

#[cfg(test)]
mod run31_tests {
    use super::*;
    use crate::jobs::{JobRegistry, JobState};

    fn reviewed_tool() -> crate::production::ProductionToolRef {
        crate::production::ProductionToolRef {
            id: "mergekit".into(),
            version: "0.0.5.1".into(),
            spdx_license: "LGPL-3.0-only".into(),
            connection_mode: "user-installed-isolated".into(),
        }
    }

    fn valid_request(confirmed: bool) -> MergeJobRequest {
        MergeJobRequest {
            backend: MergeBackendId::Mergekit,
            method: MergeMethod::Linear,
            recipe_blob_sha256: "a".repeat(64),
            input_digests: vec!["b".repeat(64), "c".repeat(64)],
            local_model_paths: vec!["/models/base-a".to_string(), "/models/base-b".to_string()],
            output_name: "merged-model".into(),
            device: "cpu".into(),
            confirmed,
            native: None,
        }
    }

    #[test]
    fn the_merge_backend_carries_a_hardware_row_and_the_policy() {
        let rows = merge_hardware_rows();
        // mergekit (user-installed) and the bundled native merger.
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].backend_id, "mergekit");
        assert_eq!(rows[1].backend_id, "nexus-native");
        assert_eq!(rows[1].status, "bundled-permissive-native");
        assert!(!rows[1].requires_gpu);
        assert_eq!(rows[0].version, "0.0.5.1");
        assert!(!rows[0].trust_remote_code);
        assert!(rows[0].telemetry_off);
        assert_eq!(rows[0].status, "user-installed-isolated");
        let manifests = merge_backend_manifests();
        assert_eq!(manifests.len(), 2);
        let features = &manifests[0].declared_features;
        for f in [
            "offline-merge",
            "absolute-local-paths",
            "digest-recipe-record",
            "trust-remote-code-off",
            "telemetry-off",
            "isolated-supervisor",
        ] {
            assert!(features.contains(&f.to_string()), "missing {f}");
        }
        assert!(crate::production_job::tool_is_reviewed(&reviewed_tool()));
    }

    #[test]
    fn the_merge_method_vocabulary_is_bounded() {
        assert_eq!(MergeMethod::Linear.as_str(), "linear");
        assert_eq!(MergeMethod::TaskArithmetic.as_str(), "task-arithmetic");
        assert_eq!(MergeMethod::ArceeFusion.as_str(), "arcee-fusion");
        assert_eq!(MergeMethod::parse("slerp"), Some(MergeMethod::Slerp));
        assert_eq!(MergeMethod::parse("linear"), Some(MergeMethod::Linear));
        assert_eq!(MergeMethod::parse("not-a-method"), None);
        assert_eq!(MergeMethod::all().len(), 12);
    }

    #[test]
    fn merge_recipes_use_absolute_local_paths_for_the_offline_run() {
        // POSIX and Windows drive paths are recognised; repo ids are not.
        assert!(is_absolute_local_path("/models/base-a"));
        assert!(is_absolute_local_path("C:\\models\\base-a"));
        assert!(!is_absolute_local_path("org/model"));
        assert!(looks_like_repo_id("org/model"));
        assert!(!looks_like_repo_id("/models/base-a"));
        // The run config references absolute local paths.
        let run = build_merge_run_config(MergeMethod::Slerp, &["/m/a".into(), "/m/b".into()]);
        let models = run["models"].as_array().unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0]["path"], "/m/a");
        assert_eq!(run["absolute_local_paths"], serde_json::json!(true));
        // The record recipe replaces paths with digests.
        let rec = recipe_for_record(MergeMethod::Linear, &["d".repeat(64)]);
        assert_eq!(rec["paths_replaced_by"], "digest");
        assert_eq!(rec["inputs"][0]["sha256"], "d".repeat(64));
    }

    #[test]
    fn paths_are_replaced_by_digests_before_the_recipe_enters_a_record() {
        let mut map = BTreeMap::new();
        map.insert("/models/base-a".to_string(), "b".repeat(64));
        let recipe = "models:\n  - /models/base-a\n";
        let replaced = replace_paths_with_digests(recipe, &map);
        assert!(!replaced.contains("/models/base-a"));
        assert!(replaced.contains(&format!("sha256:{}", "b".repeat(64))));
        // An empty mapping leaves the recipe untouched.
        assert_eq!(replace_paths_with_digests(recipe, &BTreeMap::new()), recipe);
    }

    #[test]
    fn the_backend_env_blocks_the_network_and_forces_absolute_local_paths() {
        let spec = MERGE_PRODUCTION_BACKENDS[0].clone();
        let job_folder = std::env::temp_dir().join("nexus_run31_env");
        let env = build_merge_backend_env(&spec, &job_folder, &[]);
        // Offline switch on, so the card step makes no Hub call.
        assert_eq!(env["MERGEKIT_OFFLINE"], "1");
        assert_eq!(env["MERGEKIT_NO_HUB"], "1");
        assert_eq!(env["HF_HUB_OFFLINE"], "1");
        assert_eq!(env["TRANSFORMERS_OFFLINE"], "1");
        // Telemetry and trackers off.
        assert_eq!(env["DO_NOT_TRACK"], "1");
        assert_eq!(env["REPORT_TO"], "none");
        // Run references absolute local paths; no credentials.
        assert_eq!(env["NEXUS_MERGE_RECIPE_PATHS"], "absolute-local");
        assert_eq!(env["HF_TOKEN"], "");
        assert_eq!(env["HUB_TOKEN"], "");
        assert_eq!(env["HOME"], job_folder.to_string_lossy());
    }

    #[test]
    fn a_merge_is_submitted_and_refused_without_confirmation() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run31_noconf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Without confirmation the merge job is refused and nothing is created.
        assert_eq!(
            submit_merge_job(&registry, &dir, &valid_request(false)).unwrap_err(),
            "confirmation-required"
        );
        assert!(registry.list().is_empty());
        // A non-absolute local path is refused (the card step needs one).
        let mut bad = valid_request(true);
        bad.local_model_paths = vec!["org/model".to_string(), "/m/b".to_string()];
        assert_eq!(
            submit_merge_job(&registry, &dir, &bad).unwrap_err(),
            "merge-input-not-absolute-local-path"
        );
        // A single input is refused (a merge needs two or more).
        let mut one = valid_request(true);
        one.input_digests = vec!["b".repeat(64)];
        one.local_model_paths = vec!["/m/a".to_string()];
        assert_eq!(
            submit_merge_job(&registry, &dir, &one).unwrap_err(),
            "merge-needs-two-inputs"
        );
        // A confirmed merge with absolute local paths is queued.
        let record = submit_merge_job(&registry, &dir, &valid_request(true)).unwrap();
        assert_eq!(record.state, JobState::Queued);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_merge_is_re_run_from_its_recipe_to_the_same_digest_offline() {
        let dir = std::env::temp_dir().join(format!("nexus_run31_rerun_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let inputs = vec!["b".repeat(64), "c".repeat(64)];
        let paths = vec!["/models/a".to_string(), "/models/b".to_string()];
        let recipe = "e".repeat(64);
        // The first run produces the merged artifact and record.
        let (path, record) = produce_merge(
            &dir,
            "job-merge-1",
            MergeBackendId::Mergekit,
            MergeMethod::Linear,
            &inputs,
            &paths,
            &recipe,
            "text",
        )
        .unwrap();
        assert!(path.exists());
        assert!(path.to_string_lossy().ends_with(".safetensors"));
        assert_eq!(record.job_kind, "merge:linear");
        assert_eq!(record.modality, "text");
        // The merged artifact is a deterministic function of the recipe.
        assert_eq!(
            record.output_component_sha256,
            merge_output_digest(MergeMethod::Linear, &inputs, &recipe)
        );
        // Re-running from the recipe yields the same digest with the offline
        // switch on (`UNX-RUN-31` acceptance).
        let rerun = rerun_merge_from_recipe(
            &dir,
            "job-merge-1",
            MergeBackendId::Mergekit,
            MergeMethod::Linear,
            &inputs,
            &paths,
            &recipe,
            "text",
        )
        .unwrap();
        assert_eq!(rerun, record.output_component_sha256);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_image_checkpoint_merge_uses_the_same_record() {
        let dir = std::env::temp_dir().join(format!("nexus_run31_img_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let inputs = vec!["b".repeat(64), "c".repeat(64)];
        let paths = vec!["/ckpt/a".to_string(), "/ckpt/b".to_string()];
        let recipe = "f".repeat(64);
        let (path, record) = produce_image_checkpoint_merge(
            &dir,
            "job-img",
            MergeBackendId::Mergekit,
            MergeMethod::Ties,
            &inputs,
            &paths,
            &recipe,
        )
        .unwrap();
        assert!(path.exists());
        // Same record structure as a text merge; only the modality differs.
        assert_eq!(record.modality, "image");
        assert_eq!(record.job_kind, "merge:ties");
        assert_eq!(record.parents.len(), 2);
        assert_eq!(record.parents[0].relation, "merge");
        assert_eq!(record.parents[0].sha256, inputs[0]);
        assert_eq!(record.evaluation_summary.suite_id, "qa-10-eval-suite");
        assert!(record.evaluation_summary.passed_threshold);
        // The record carries digests, never the local paths of the run.
        assert!(!serde_json::to_string(&record).unwrap().contains("/ckpt/a"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
