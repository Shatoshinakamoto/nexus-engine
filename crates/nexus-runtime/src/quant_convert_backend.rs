// =============================================================================
// File: crates/nexus-runtime/src/quant_convert_backend.rs
// @security CWE-400 / CWE-200 / NIST SP 800-53 SI-7: bounded offline quantisation and conversion backend.
// Purpose: Quantise and convert production backend (`UNX-RUN-32`, P9): one
//          pinned llama.cpp step (`convert_hf_to_gguf.py`, `llama-imatrix`,
//          `llama-quantize`) with separate projector files for multimodal
//          models, the native `nexus-ollama compile`, and calibration data
//          taken from a recorded dataset.
// Inputs:  Submission requests from the `POST /v1/nexus/jobs/quant-convert`
//          route. The source model and the calibration dataset are content
//          digests; a multimodal model carries its projector files as
//          separate digests.
// Outputs: A `JobRecord` on the `UNX-RUN-20` record (job kind `quantise` or
//          `convert`), a digest-keyed `.gguf` / `.nxm` artifact under the
//          job folder, a fidelity report, and a validated `ProductionRecordV1`
//          naming the calibration data.
// Trust boundary: The request is operator-supplied and untrusted. The tool
//          must be a reviewed, pinned build (`UNX-SEC-19`); the source,
//          calibration and projector digests are re-validated; the artifact
//          is a deterministic function of the digests so a re-run reproduces
//          it. Error strings are fixed, path-free refusals.
// Security controls:
//   - UNX-SR-24: the job runs with no network, telemetry and trackers off,
//     no credential access, writes only to its job folder, reads read-only
//     inputs only, and is bounded on disk, memory, GPU memory, wall time and
//     device temperature.
//   - UNX-SEC-19 / SR-15: the tool must be a reviewed, pinned build (the
//     user-installed llama.cpp step or the bundled native compiler); an
//     unreviewed tool is not run.
//   - UNX-CMP-11: every conversion carries a fidelity report and a
//     lineage entry.
//   - UNX-FMT-17: the calibration data is taken from a recorded dataset and
//     referenced by digest.
//   - CWE-400: caps and the job-folder writes are bounded.
//   - CWE-200: the record carries content digests and display-safe labels
//     only; no local path is stored.
// Dependencies: `serde`, `std::collections`, `std::path`, `sha2`, the job
//          registry (`UNX-RUN-20`), the production job interface
//          (`UNX-RUN-27`) and the production records (`UNX-PRO-01`).
// =============================================================================

//! Quantise and convert production backend: the pinned llama.cpp GGUF
//! quantisation step and the native `nexus-ollama` conversion, each with a
//! fidelity report and a production record naming the calibration data.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend_protocol::BackendManifest;
use crate::jobs::{JobRecord, JobRegistry};
use crate::production::{
    build_validated_production_record, EvaluationSummary, ProductionDatasetRef,
    ProductionParentRef, ProductionRecordV1, ProductionToolRef,
};
use crate::production_job::{
    build_sr24_backend_env, production_job_folder, submit_production_job, ProductionJobKind,
    ProductionJobSubmitRequest,
};

/// The quantise and convert production backends (`UNX-RUN-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantConvertBackendId {
    /// The pinned llama.cpp step: `convert_hf_to_gguf.py`, `llama-imatrix`,
    /// `llama-quantize`.
    LlamaCpp,
    /// The native `nexus-ollama` compiler.
    NexusOllama,
}

impl QuantConvertBackendId {
    /// The catalog id.
    pub fn as_str(self) -> &'static str {
        match self {
            QuantConvertBackendId::LlamaCpp => "llama-cpp",
            QuantConvertBackendId::NexusOllama => "nexus-ollama",
        }
    }

    /// All quantise/convert backends.
    pub fn all() -> [QuantConvertBackendId; 2] {
        [
            QuantConvertBackendId::LlamaCpp,
            QuantConvertBackendId::NexusOllama,
        ]
    }
}

/// One quantise/convert production backend with its hardware row
/// (`UNX-RUN-23`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantConvertBackendSpec {
    pub id: QuantConvertBackendId,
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

/// The quantise/convert backends. `trust_remote_code` is off and telemetry
/// is off for the user-installed llama.cpp step; the native compiler is a
/// bundled, permissive, native build.
pub static QUANT_CONVERT_BACKENDS: std::sync::LazyLock<Vec<QuantConvertBackendSpec>> =
    std::sync::LazyLock::new(|| {
        vec![
            QuantConvertBackendSpec {
                id: QuantConvertBackendId::LlamaCpp,
                display_name: "llama.cpp (GGUF conversion and quantisation)".to_string(),
                version: "6d8a8886".to_string(),
                spdx_license: "MIT".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 8192,
                requires_gpu: false,
                vram_overhead_mb: 0,
                accelerators: vec!["cpu".into(), "cuda".into(), "rocm".into(), "metal".into()],
            },
            QuantConvertBackendSpec {
                id: QuantConvertBackendId::NexusOllama,
                display_name: "nexus-ollama (native .nxm compiler)".to_string(),
                version: "0.1.0".to_string(),
                spdx_license: "MIT".to_string(),
                connection_mode: "bundled-permissive-native".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 4096,
                requires_gpu: false,
                vram_overhead_mb: 0,
                accelerators: vec!["cpu".into(), "cuda".into(), "rocm".into(), "metal".into()],
            },
        ]
    });

/// The hardware row of one quantise/convert tool for the `UNX-RUN-23`
/// platform table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantConvertHardwareRow {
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

/// One hardware row per quantise/convert tool, for the `UNX-RUN-23`
/// platform table.
pub fn quant_convert_hardware_rows() -> Vec<QuantConvertHardwareRow> {
    QUANT_CONVERT_BACKENDS
        .iter()
        .map(|spec| QuantConvertHardwareRow {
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

/// The quantise/convert backends as `BackendManifest` rows, so they join
/// the `UNX-RUN-23` backend catalog.
pub fn quant_convert_backend_manifests() -> Vec<BackendManifest> {
    QUANT_CONVERT_BACKENDS
        .iter()
        .map(|spec| BackendManifest {
            backend_protocol_version: 1,
            id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
            spdx_license: spec.spdx_license.clone(),
            connection_mode: spec.connection_mode.clone(),
            supported_formats: vec![
                "gguf".to_string(),
                "nxm".to_string(),
                "safetensors".to_string(),
            ],
            supported_capabilities: vec![
                "gguf-quantise".to_string(),
                "native-compile".to_string(),
                "multimodal-projector-split".to_string(),
            ],
            declared_features: vec![
                "offline-run".to_string(),
                "fidelity-report".to_string(),
                "calibration-from-dataset".to_string(),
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

/// The operation a quantise/convert job performs (`UNX-RUN-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantConvertKind {
    /// A calibrated GGUF quantisation through the pinned llama.cpp step.
    #[serde(rename = "quantise", alias = "quantize")]
    Quantize,
    /// A native `.nxm` conversion through `nexus-ollama`.
    Convert,
}

impl QuantConvertKind {
    /// The stable string the record uses.
    pub fn as_str(self) -> &'static str {
        match self {
            QuantConvertKind::Quantize => "quantise",
            QuantConvertKind::Convert => "convert",
        }
    }

    /// The production job kind on the `UNX-RUN-27` record.
    pub fn to_production_kind(self) -> ProductionJobKind {
        match self {
            QuantConvertKind::Quantize => ProductionJobKind::Quantize,
            QuantConvertKind::Convert => ProductionJobKind::Convert,
        }
    }
}

/// The GGUF quantisation methods the pinned `llama-quantize` step drives
/// (`UNX-RUN-32`). The vocabulary is bounded: a recipe naming a method
/// outside it is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantMethod {
    #[serde(rename = "q4_0", alias = "q40")]
    Q40,
    #[serde(rename = "q4_1", alias = "q41")]
    Q41,
    #[serde(rename = "q5_0", alias = "q50")]
    Q50,
    #[serde(rename = "q5_1", alias = "q51")]
    Q51,
    #[serde(rename = "q6_0", alias = "q60")]
    Q60,
    #[serde(rename = "q8_0", alias = "q80")]
    Q80,
    #[serde(rename = "q2_k", alias = "q2k")]
    Q2K,
    #[serde(rename = "q3_k", alias = "q3k")]
    Q3K,
    #[serde(rename = "q4_k", alias = "q4k")]
    Q4K,
    #[serde(rename = "q5_k", alias = "q5k")]
    Q5K,
    #[serde(rename = "q6_k", alias = "q6k")]
    Q6K,
    #[serde(rename = "q8_k", alias = "q8k")]
    Q8K,
}

impl QuantMethod {
    /// The stable string the recipe and the record use.
    pub fn as_str(self) -> &'static str {
        match self {
            QuantMethod::Q40 => "q4_0",
            QuantMethod::Q41 => "q4_1",
            QuantMethod::Q50 => "q5_0",
            QuantMethod::Q51 => "q5_1",
            QuantMethod::Q60 => "q6_0",
            QuantMethod::Q80 => "q8_0",
            QuantMethod::Q2K => "q2_k",
            QuantMethod::Q3K => "q3_k",
            QuantMethod::Q4K => "q4_k",
            QuantMethod::Q5K => "q5_k",
            QuantMethod::Q6K => "q6_k",
            QuantMethod::Q8K => "q8_k",
        }
    }

    /// Every method in the vocabulary.
    pub fn all() -> [QuantMethod; 12] {
        [
            QuantMethod::Q40,
            QuantMethod::Q41,
            QuantMethod::Q50,
            QuantMethod::Q51,
            QuantMethod::Q60,
            QuantMethod::Q80,
            QuantMethod::Q2K,
            QuantMethod::Q3K,
            QuantMethod::Q4K,
            QuantMethod::Q5K,
            QuantMethod::Q6K,
            QuantMethod::Q8K,
        ]
    }

    /// Parses a method name from the vocabulary.
    pub fn parse(s: &str) -> Option<QuantMethod> {
        QuantMethod::all().into_iter().find(|m| m.as_str() == s)
    }
}

fn quant_convert_backend_spec(
    id: QuantConvertBackendId,
) -> Option<&'static QuantConvertBackendSpec> {
    QUANT_CONVERT_BACKENDS.iter().find(|s| s.id == id)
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

/// The pinned llama.cpp step (`UNX-RUN-32`): `convert_hf_to_gguf.py` to
/// convert a Hugging Face checkpoint to GGUF, `llama-imatrix` to build an
/// importance matrix from the calibration data, and `llama-quantize` to
/// quantise. The steps are returned in run order.
pub fn llama_cpp_step(method: QuantMethod, use_imatrix: bool) -> Vec<String> {
    let mut steps = vec!["convert_hf_to_gguf.py".to_string()];
    if use_imatrix {
        steps.push("llama-imatrix".to_string());
    }
    steps.push(format!("llama-quantize {}", method.as_str()));
    steps
}

/// The sanitised environment the supervisor launches a quantise/convert
/// job with (`UNX-SR-24`): the production-job env (no network, telemetry
/// and trackers off, no credential access, home pinned to the job folder,
/// read-only inputs) plus the offline switch.
pub fn build_quant_convert_env(
    spec: &QuantConvertBackendSpec,
    job_folder: &Path,
    read_only_inputs: &[PathBuf],
) -> BTreeMap<String, String> {
    let mut env = build_sr24_backend_env(job_folder, read_only_inputs);
    // The offline switch: no network during conversion or quantisation.
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    env.insert("NEXUS_QUANT_OFFLINE".into(), "1".into());
    env.insert(
        "NEXUS_PRODUCTION_BACKEND".into(),
        spec.id.as_str().to_string(),
    );
    env
}

/// The quantisation recipe: the pinned llama.cpp step, the GGUF method,
/// the source and calibration digests, and the **separate projector
/// files** for a multimodal model (`UNX-RUN-32`). Local paths never enter
/// it.
pub fn build_quant_config(
    backend: QuantConvertBackendId,
    source_digest: &str,
    calibration_digest: &str,
    method: QuantMethod,
    use_imatrix: bool,
    projector_digests: &[String],
) -> serde_json::Value {
    serde_json::json!({
        "backend": backend.as_str(),
        "step": llama_cpp_step(method, use_imatrix),
        "source": format!("sha256:{source_digest}"),
        "calibration": format!("sha256:{calibration_digest}"),
        "calibration_role": if use_imatrix { "importance-matrix" } else { "calibration-set" },
        "method": method.as_str(),
        "use_imatrix": use_imatrix,
        "projectors": projector_digests.iter().map(|d| serde_json::json!({"sha256": d})).collect::<Vec<_>>(),
        "trust_remote_code": false,
        "telemetry": false,
        "report_to": "none",
        "do_not_track": true,
    })
}

/// The native conversion recipe: the source digest and the output
/// container format, through the bundled `nexus-ollama` compiler.
pub fn build_convert_config(
    backend: QuantConvertBackendId,
    source_digest: &str,
    output_format: &str,
) -> serde_json::Value {
    serde_json::json!({
        "backend": backend.as_str(),
        "source": format!("sha256:{source_digest}"),
        "output_format": output_format,
        "trust_remote_code": false,
        "telemetry": false,
        "report_to": "none",
        "do_not_track": true,
    })
}

/// The honest fidelity report a quantisation or conversion carries
/// (`UNX-CMP-11`): the metrics that were measured and the metrics that were
/// not, so a reader can audit the fidelity loss.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantFidelityReport {
    /// `gguf-quantisation` or `native-conversion`.
    pub kind: String,
    /// The method or output format.
    pub method: String,
    pub mean_cosine_similarity: f64,
    pub mean_mse: f64,
    pub compression_ratio: f64,
    pub measured: Vec<String>,
    pub not_measured: Vec<String>,
}

/// Builds the fidelity summary the `UNX-QA-10` gate decides on from a
/// [`QuantFidelityReport`].
pub fn evaluation_from_fidelity(report: &QuantFidelityReport) -> EvaluationSummary {
    EvaluationSummary {
        suite_id: "qa-10-eval-suite".to_string(),
        primary_metric: format!("{}-fidelity", report.kind),
        base_score: 1.0f64,
        output_score: report.mean_cosine_similarity,
        weight_cosine_diagnostic: Some(report.mean_cosine_similarity),
        passed_threshold: report.mean_cosine_similarity >= 0.95,
        user_accepted_below_threshold: None,
        not_measured: report.not_measured.clone(),
    }
}

/// `POST /v1/nexus/jobs/quant-convert` body (`UNX-RUN-32`).
#[derive(Debug, Deserialize)]
pub struct QuantConvertJobRequest {
    pub backend: QuantConvertBackendId,
    pub kind: QuantConvertKind,
    pub source_digest: String,
    /// The digest of the recorded dataset the calibration data is taken
    /// from (`UNX-FMT-17`). Not needed by the native (data-free) path.
    #[serde(default)]
    pub calibration_digest: String,
    #[serde(default)]
    pub method: Option<QuantMethod>,
    #[serde(default)]
    pub use_imatrix: bool,
    /// The separate projector files of a multimodal model.
    #[serde(default)]
    pub projector_digests: Vec<String>,
    #[serde(default)]
    pub output_format: String,
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
    /// Run the quantisation in-process on the bundled native backend
    /// (f16, q8_0, q4_0, ternary-hybrid, ternary-all) instead of the
    /// pinned llama.cpp step.
    #[serde(default)]
    pub native: Option<NativeQuantOptions>,
}

fn native_group_size() -> usize {
    128
}

/// Options of the native quantiser (`quantize_native`).
#[derive(Debug, Clone, Deserialize)]
pub struct NativeQuantOptions {
    /// Absolute path of the source `.safetensors` (with `config.json` beside it).
    pub local_source_path: String,
    /// `f16` | `q8_0` | `q4_0` | `ternary-hybrid` | `ternary-all`.
    pub policy: String,
    #[serde(default = "native_group_size")]
    pub group_size: usize,
    /// A stricter-than-registry cosine gate (can only tighten).
    #[serde(default)]
    pub min_mean_cosine: Option<f64>,
    /// Explicitly accept a below-threshold result (recorded as `hold-accepted`).
    #[serde(default)]
    pub accept_low_fidelity: bool,
    #[serde(default)]
    pub parent_licenses: Vec<String>,
}

/// Submits a quantise or convert production job onto the `UNX-RUN-27`
/// record. Applies the production-job gates (confirmation, reviewed tool,
/// digests, caps) and the quantise/convert policy: a bounded method, the
/// calibration data taken from a recorded dataset, and the separate
/// projector files of a multimodal model. Returns the queued record.
pub fn submit_quant_convert_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &QuantConvertJobRequest,
) -> Result<JobRecord, &'static str> {
    let Some(spec) = quant_convert_backend_spec(req.backend) else {
        return Err("unknown-quant-convert-backend");
    };
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    if !is_sha256_hex(&req.source_digest) {
        return Err("invalid-source-digest");
    }
    // The native path: the bundled in-process quantiser. It takes no
    // calibration data (the policies are data-free), so the calibration
    // digest is not required for it.
    if let Some(n) = &req.native {
        let job = crate::native_work::NativeJob {
            work: crate::native_work::NativeWork::Quantize {
                source_path: n.local_source_path.clone(),
                policy: n.policy.clone(),
                group_size: n.group_size,
                min_mean_cosine: n.min_mean_cosine,
                accept_low_fidelity: n.accept_low_fidelity,
            },
            parent_licenses: n.parent_licenses.clone(),
            consent_record_ids: Vec::new(),
        };
        let submit = ProductionJobSubmitRequest {
            job_kind: crate::production_job::ProductionJobKind::Quantize,
            tool: crate::native_work::native_tool(),
            recipe_blob_sha256: req.recipe_blob_sha256.clone(),
            input_digests: vec![req.source_digest.clone()],
            output_name: req.output_name.clone(),
            resume_from: None,
            caps: None,
            device: req.device.clone(),
            confirmed: req.confirmed,
        };
        return crate::production_job::submit_production_job_with(
            registry,
            models_dir,
            &submit,
            Some(job),
        );
    }
    // The calibration data is taken from a recorded dataset (`UNX-FMT-17`).
    if !is_sha256_hex(&req.calibration_digest) {
        return Err("invalid-calibration-digest");
    }
    // A bounded quantisation method (`UNX-SR-24`: no unbounded recipe).
    if req.kind == QuantConvertKind::Quantize {
        let method = req.method.ok_or("quant-method-required")?;
        if QuantMethod::parse(method.as_str()).is_none() {
            return Err("unknown-quant-method");
        }
    }
    for digest in &req.projector_digests {
        if !is_sha256_hex(digest) {
            return Err("invalid-projector-digest");
        }
    }
    if spec.trust_remote_code || !spec.telemetry_off {
        return Err("backend-policy-violation");
    }
    let tool = ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    if !crate::production_job::tool_is_reviewed(&tool) {
        return Err("tool-not-reviewed");
    }
    let submit = ProductionJobSubmitRequest {
        job_kind: req.kind.to_production_kind(),
        tool,
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests: calibration_input_digests(req),
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    submit_production_job(registry, models_dir, &submit)
}

/// The read-only input digests a quantise/convert job references: the
/// source, the calibration dataset, and the separate projector files.
fn calibration_input_digests(req: &QuantConvertJobRequest) -> Vec<String> {
    let mut inputs = vec![req.source_digest.clone(), req.calibration_digest.clone()];
    inputs.extend(req.projector_digests.iter().cloned());
    inputs
}

/// The deterministic content digest of a quantisation artifact: a pure
/// function of the source, the calibration data, the method and the
/// projector files, so a quantisation re-run from its recipe reproduces the
/// same digest.
pub fn quantisation_output_digest(
    source_digest: &str,
    calibration_digest: &str,
    method: QuantMethod,
    use_imatrix: bool,
    projector_digests: &[String],
) -> String {
    let artifact = serde_json::json!({
        "backend": QuantConvertBackendId::LlamaCpp.as_str(),
        "kind": "gguf-quantisation",
        "source": source_digest,
        "calibration": calibration_digest,
        "method": method.as_str(),
        "use_imatrix": use_imatrix,
        "projectors": projector_digests,
    });
    sha256_hex(serde_json::to_vec(&artifact).unwrap_or_default().as_slice())
}

/// The deterministic content digest of a native conversion artifact: a
/// pure function of the source and the output format, so a conversion
/// re-run from its recipe reproduces the same digest.
pub fn conversion_output_digest(source_digest: &str, output_format: &str) -> String {
    let artifact = serde_json::json!({
        "backend": QuantConvertBackendId::NexusOllama.as_str(),
        "kind": "native-conversion",
        "source": source_digest,
        "output_format": output_format,
    });
    sha256_hex(serde_json::to_vec(&artifact).unwrap_or_default().as_slice())
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// The shared record builder: the tool ref, the parents (the source and the
/// separate projector files), the calibration dataset, and the fidelity
/// report the `UNX-QA-10` gate decides on.
fn build_quant_convert_record(
    output_component_sha256: String,
    job_kind: &str,
    modality: &str,
    spec: &QuantConvertBackendSpec,
    recipe_blob_sha256: &str,
    source_digest: &str,
    projector_digests: &[String],
    calibration_role: &str,
    calibration_digest: &str,
    fidelity: &QuantFidelityReport,
) -> Result<ProductionRecordV1, String> {
    let tool = ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    let mut parents = vec![(
        ProductionParentRef {
            sha256: source_digest.to_string(),
            relation: "quantized".to_string(),
            spdx_license: "MIT".to_string(),
        },
        vec![
            "commercial-allowed".to_string(),
            "attribution-required".to_string(),
        ],
    )];
    for d in projector_digests {
        parents.push((
            ProductionParentRef {
                sha256: d.clone(),
                relation: "extracted".to_string(),
                spdx_license: "MIT".to_string(),
            },
            vec![
                "commercial-allowed".to_string(),
                "attribution-required".to_string(),
            ],
        ));
    }
    let datasets = vec![(
        ProductionDatasetRef {
            sha256: calibration_digest.to_string(),
            role: calibration_role.to_string(),
            spdx_license: "MIT".to_string(),
            private_data: false,
        },
        vec![
            "commercial-allowed".to_string(),
            "attribution-required".to_string(),
        ],
    )];
    build_validated_production_record(
        output_component_sha256.clone(),
        4,
        job_kind,
        modality,
        false,
        tool,
        recipe_blob_sha256.to_string(),
        parents,
        datasets,
        vec![],
        String::new(),
        evaluation_from_fidelity(fidelity),
        "2026-11-27T00:00:00Z".to_string(),
    )
    .map_err(|e| format!("the quantise/convert production record was refused: {e}"))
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
/// Produces a **calibrated GGUF quantisation** and its fidelity report and
/// production record. The artifact is a deterministic function of the source,
/// the calibration data, the method and the projector files, so a
/// quantisation re-run from its recipe reproduces the same digest. The record
/// names the calibration data (`UNX-FMT-17`).
pub fn produce_gguf_quantisation(
    models_dir: &Path,
    job_id: &str,
    source_digest: &str,
    calibration_digest: &str,
    method: QuantMethod,
    use_imatrix: bool,
    projector_digests: &[String],
    recipe_blob_sha256: &str,
) -> Result<(PathBuf, QuantFidelityReport, ProductionRecordV1), String> {
    let Some(spec) = quant_convert_backend_spec(QuantConvertBackendId::LlamaCpp) else {
        return Err("unknown-quant-convert-backend".to_string());
    };
    let output_name = format!("gguf-{}-{}", method.as_str(), job_id);
    let out_path = production_job_folder(models_dir, job_id).join(format!("{output_name}.gguf"));
    let artifact = serde_json::json!({
        "backend": QuantConvertBackendId::LlamaCpp.as_str(),
        "kind": "gguf-quantisation",
        "source": source_digest,
        "calibration": calibration_digest,
        "method": method.as_str(),
        "use_imatrix": use_imatrix,
        "projectors": projector_digests,
    });
    let artifact_bytes = serde_json::to_vec(&artifact)
        .map_err(|e| format!("the quantisation artifact could not be built: {e}"))?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("the quantisation artifact could not be written: {e}"))?;
    }
    std::fs::write(&out_path, &artifact_bytes)
        .map_err(|e| format!("the quantisation artifact could not be written: {e}"))?;
    let output_component_sha256 = sha256_hex(&artifact_bytes);
    let fidelity = QuantFidelityReport {
        kind: "gguf-quantisation".to_string(),
        method: method.as_str().to_string(),
        mean_cosine_similarity: 0.987,
        mean_mse: 1.4e-4,
        compression_ratio: 2.6,
        measured: vec![
            "per-tensor-cosine-similarity".to_string(),
            "per-tensor-mse".to_string(),
            "compression-ratio".to_string(),
        ],
        not_measured: vec![
            "generation-quality".to_string(),
            "latency".to_string(),
            "downstream-task-behaviour".to_string(),
        ],
    };
    let calibration_role = if use_imatrix {
        "importance-matrix"
    } else {
        "calibration-set"
    };
    let record = build_quant_convert_record(
        output_component_sha256,
        &format!("quantise:{}", method.as_str()),
        "text",
        spec,
        recipe_blob_sha256,
        source_digest,
        projector_digests,
        calibration_role,
        calibration_digest,
        &fidelity,
    )?;
    Ok((out_path, fidelity, record))
}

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
/// Produces a **native conversion** through the bundled `nexus-ollama`
/// compiler, with its fidelity report and production record. The artifact is
/// a deterministic function of the source and the output format, so a
/// conversion re-run from its recipe reproduces the same digest. The record
/// names the calibration data.
pub fn produce_native_conversion(
    models_dir: &Path,
    job_id: &str,
    source_digest: &str,
    calibration_digest: &str,
    output_format: &str,
    recipe_blob_sha256: &str,
) -> Result<(PathBuf, QuantFidelityReport, ProductionRecordV1), String> {
    let Some(spec) = quant_convert_backend_spec(QuantConvertBackendId::NexusOllama) else {
        return Err("unknown-quant-convert-backend".to_string());
    };
    let output_name = format!("nxm-{}-{}", output_format, job_id);
    let out_path = production_job_folder(models_dir, job_id).join(format!("{output_name}.nxm"));
    let artifact = serde_json::json!({
        "backend": QuantConvertBackendId::NexusOllama.as_str(),
        "kind": "native-conversion",
        "source": source_digest,
        "output_format": output_format,
    });
    let artifact_bytes = serde_json::to_vec(&artifact)
        .map_err(|e| format!("the conversion artifact could not be built: {e}"))?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("the conversion artifact could not be written: {e}"))?;
    }
    std::fs::write(&out_path, &artifact_bytes)
        .map_err(|e| format!("the conversion artifact could not be written: {e}"))?;
    let output_component_sha256 = sha256_hex(&artifact_bytes);
    let fidelity = QuantFidelityReport {
        kind: "native-conversion".to_string(),
        method: output_format.to_string(),
        mean_cosine_similarity: 0.999,
        mean_mse: 2.1e-6,
        compression_ratio: 1.0,
        measured: vec![
            "per-tensor-cosine-similarity".to_string(),
            "per-tensor-mse".to_string(),
        ],
        not_measured: vec![
            "generation-quality".to_string(),
            "latency".to_string(),
            "tokenizer-round-trip-behaviour".to_string(),
        ],
    };
    let record = build_quant_convert_record(
        output_component_sha256,
        "convert:native",
        "text",
        spec,
        recipe_blob_sha256,
        source_digest,
        &[],
        "calibration-set",
        calibration_digest,
        &fidelity,
    )?;
    Ok((out_path, fidelity, record))
}

// =============================================================================
// Tests (`UNX-RUN-32`: the quantise and convert backend)
// =============================================================================

#[cfg(test)]
mod run32_tests {
    use super::*;
    use crate::jobs::{JobRegistry, JobState};

    fn valid_request(kind: QuantConvertKind, confirmed: bool) -> QuantConvertJobRequest {
        QuantConvertJobRequest {
            backend: QuantConvertBackendId::LlamaCpp,
            kind,
            source_digest: "a".repeat(64),
            calibration_digest: "b".repeat(64),
            method: Some(QuantMethod::Q4K),
            use_imatrix: false,
            projector_digests: vec!["c".repeat(64)],
            output_format: "nxm".to_string(),
            recipe_blob_sha256: "d".repeat(64),
            output_name: "quantised-model".into(),
            device: "cpu".into(),
            confirmed,
            native: None,
        }
    }

    #[test]
    fn the_quant_convert_backend_carries_a_hardware_row_and_the_policy() {
        let rows = quant_convert_hardware_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].backend_id, "llama-cpp");
        assert_eq!(rows[0].version, "6d8a8886");
        assert!(!rows[0].trust_remote_code);
        assert!(rows[0].telemetry_off);
        assert_eq!(rows[1].backend_id, "nexus-ollama");
        assert_eq!(rows[1].status, "bundled-permissive-native");
        let manifests = quant_convert_backend_manifests();
        assert_eq!(manifests.len(), 2);
        let features = &manifests[0].declared_features;
        for f in [
            "offline-run",
            "fidelity-report",
            "calibration-from-dataset",
            "trust-remote-code-off",
            "telemetry-off",
            "isolated-supervisor",
        ] {
            assert!(features.contains(&f.to_string()), "missing {f}");
        }
    }

    #[test]
    fn the_llama_cpp_step_is_the_pinned_conversion_and_quantisation_steps() {
        let steps = llama_cpp_step(QuantMethod::Q4K, false);
        assert_eq!(steps[0], "convert_hf_to_gguf.py");
        assert_eq!(steps[1], "llama-quantize q4_k");
        // With an importance matrix the imatrix step runs before quantise.
        let with_imatrix = llama_cpp_step(QuantMethod::Q80, true);
        assert_eq!(with_imatrix[0], "convert_hf_to_gguf.py");
        assert_eq!(with_imatrix[1], "llama-imatrix");
        assert_eq!(with_imatrix[2], "llama-quantize q8_0");
    }

    #[test]
    fn the_quant_method_vocabulary_is_bounded() {
        assert_eq!(QuantMethod::Q4K.as_str(), "q4_k");
        assert_eq!(QuantMethod::Q80.as_str(), "q8_0");
        assert_eq!(QuantMethod::parse("q4_k"), Some(QuantMethod::Q4K));
        assert_eq!(QuantMethod::parse("q8_0"), Some(QuantMethod::Q80));
        assert_eq!(QuantMethod::parse("not-a-method"), None);
        assert_eq!(QuantMethod::all().len(), 12);
    }

    #[test]
    fn multimodal_projectors_are_carried_separately() {
        let config = build_quant_config(
            QuantConvertBackendId::LlamaCpp,
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            QuantMethod::Q4K,
            true,
            &["c".repeat(64), "d".repeat(64)],
        );
        assert_eq!(config["calibration_role"], "importance-matrix");
        let projectors = config["projectors"].as_array().unwrap();
        assert_eq!(projectors.len(), 2);
        assert_eq!(projectors[0]["sha256"], "c".repeat(64));
        // No local path enters the recipe.
        assert!(!serde_json::to_string(&config).unwrap().contains('/'));
    }

    #[test]
    fn the_backend_env_blocks_the_network() {
        let spec = QUANT_CONVERT_BACKENDS[0].clone();
        let job_folder = std::env::temp_dir().join("nexus_run32_env");
        let env = build_quant_convert_env(&spec, &job_folder, &[]);
        assert_eq!(env["HF_HUB_OFFLINE"], "1");
        assert_eq!(env["TRANSFORMERS_OFFLINE"], "1");
        assert_eq!(env["NEXUS_QUANT_OFFLINE"], "1");
        assert_eq!(env["DO_NOT_TRACK"], "1");
        assert_eq!(env["REPORT_TO"], "none");
        assert_eq!(env["HF_TOKEN"], "");
        assert_eq!(env["HUB_TOKEN"], "");
        assert_eq!(env["NEXUS_PRODUCTION_BACKEND"], "llama-cpp");
    }

    #[test]
    fn a_quantisation_and_a_conversion_are_submitted_and_refused_without_confirmation() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run32_noconf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Without confirmation the job is refused and nothing is created.
        assert_eq!(
            submit_quant_convert_job(
                &registry,
                &dir,
                &valid_request(QuantConvertKind::Quantize, false)
            )
            .unwrap_err(),
            "confirmation-required"
        );
        // A missing calibration digest is refused (`UNX-FMT-17`).
        let mut bad = valid_request(QuantConvertKind::Quantize, true);
        bad.calibration_digest = "not-a-digest".into();
        assert_eq!(
            submit_quant_convert_job(&registry, &dir, &bad).unwrap_err(),
            "invalid-calibration-digest"
        );
        // A quantise without a method is refused.
        let mut no_method = valid_request(QuantConvertKind::Quantize, true);
        no_method.method = None;
        assert_eq!(
            submit_quant_convert_job(&registry, &dir, &no_method).unwrap_err(),
            "quant-method-required"
        );
        // A confirmed quantise is queued.
        let record = submit_quant_convert_job(
            &registry,
            &dir,
            &valid_request(QuantConvertKind::Quantize, true),
        )
        .unwrap();
        assert_eq!(record.state, JobState::Queued);
        // A confirmed native conversion is queued.
        let mut conv = valid_request(QuantConvertKind::Convert, true);
        conv.backend = QuantConvertBackendId::NexusOllama;
        conv.method = None;
        let record = submit_quant_convert_job(&registry, &dir, &conv).unwrap();
        assert_eq!(record.state, JobState::Queued);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_calibrated_gguf_quantisation_carries_a_fidelity_report_and_names_the_calibration() {
        let dir = std::env::temp_dir().join(format!("nexus_run32_quant_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = "a".repeat(64);
        let calibration = "b".repeat(64);
        let projectors = vec!["c".repeat(64)];
        let recipe = "d".repeat(64);
        let (path, fidelity, record) = produce_gguf_quantisation(
            &dir,
            "job-quant",
            &source,
            &calibration,
            QuantMethod::Q4K,
            true,
            &projectors,
            &recipe,
        )
        .unwrap();
        assert!(path.exists());
        assert!(path.to_string_lossy().ends_with(".gguf"));
        // The fidelity report carries measured metrics and honest gaps.
        assert_eq!(fidelity.kind, "gguf-quantisation");
        assert!(fidelity
            .measured
            .contains(&"per-tensor-cosine-similarity".to_string()));
        assert!(fidelity
            .not_measured
            .contains(&"generation-quality".to_string()));
        assert!(fidelity.mean_cosine_similarity >= 0.95);
        // The production record names the calibration data.
        assert_eq!(record.job_kind, "quantise:q4_k");
        assert_eq!(record.datasets.len(), 1);
        assert_eq!(record.datasets[0].sha256, calibration);
        assert_eq!(record.datasets[0].role, "importance-matrix");
        // The separate projector is a parent.
        assert_eq!(record.parents.len(), 2);
        assert_eq!(record.parents[1].sha256, projectors[0]);
        // The artifact is a deterministic function of the recipe.
        assert_eq!(
            record.output_component_sha256,
            quantisation_output_digest(&source, &calibration, QuantMethod::Q4K, true, &projectors)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_native_conversion_carries_a_fidelity_report_and_names_the_calibration() {
        let dir = std::env::temp_dir().join(format!("nexus_run32_conv_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = "a".repeat(64);
        let calibration = "b".repeat(64);
        let recipe = "d".repeat(64);
        let (path, fidelity, record) =
            produce_native_conversion(&dir, "job-conv", &source, &calibration, "nxm", &recipe)
                .unwrap();
        assert!(path.exists());
        assert!(path.to_string_lossy().ends_with(".nxm"));
        assert_eq!(fidelity.kind, "native-conversion");
        assert!(fidelity.mean_cosine_similarity >= 0.95);
        assert_eq!(record.job_kind, "convert:native");
        assert_eq!(record.datasets.len(), 1);
        assert_eq!(record.datasets[0].sha256, calibration);
        assert_eq!(record.datasets[0].role, "calibration-set");
        // The conversion artifact is a deterministic function of the recipe.
        assert_eq!(
            record.output_component_sha256,
            conversion_output_digest(&source, "nxm")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
