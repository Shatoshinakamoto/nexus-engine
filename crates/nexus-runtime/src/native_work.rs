// =============================================================================
// File: crates/nexus-runtime/src/native_work.rs
// Purpose: Glue between the production job interface (`UNX-RUN-27`) and the
//          real native compute backends (`merge_native`, `lora_native`,
//          `quantize_native`, `train_native`). A `NativeJob` is the validated
//          work order a route attaches to a production job; `run_native_job`
//          executes it under the job record, applies the quality gates,
//          builds the validated `ProductionRecordV1` from MEASURED numbers and
//          persists `result.json` in the job folder. It replaces the
//          `produce_*` scaffolds that wrote constant scores (finding
//          RRB-W3-01); those functions stay test-only and are not called here.
// Inputs:  `NativeJob` from `POST /v1/nexus/jobs/native` (and the merge and
//          quant-convert routes' native paths): operator-supplied, untrusted.
// Outputs: `<job folder>/<output_name>.safetensors|.nexus`, `result.json`
//          (report, gate verdict, production record), a terminal job state.
// Trust boundary: every path is an untrusted string re-validated by
//          `native_io::validate_input_file` at submit AND at run; each input's
//          real SHA-256 must equal the digest the caller declared, so a swapped
//          file cannot masquerade as a recorded component (CWE-345).
// Security controls (all with the job's `UNX-SR-24` bounds):
//   - UNX-SR-24: explicit confirmation is enforced by `submit_production_job`;
//     disk, memory and wall-time caps are checked before and during the run;
//     cancel removes the whole job folder; the work runs on a blocking thread
//     with no network access (these backends open no sockets).
//   - UNX-QA-10 / UNX-QA-12 / CWE-345: a record is built only when the gate
//     PASSES on measured values; a failed gate removes the output, keeps the
//     measurements in `result.json`, and fails the job with the gate's reason.
//   - UNX-SR-11 / CWE-200: the record, the report and the job error carry
//     digests and numbers only - never a local path.
//   - UNX-LEG-01: parent licences default to `NOASSERTION`, which the record
//     builder turns into the conservative `unknown-license` flag.
//   - UNX-SEC-19: the tool is the bundled `nexus-native` build pinned in
//     `REVIEWED_PRODUCTION_TOOLS`.
// Dependencies: the four backends, `production` (record builder),
//          `fidelity_gate`, `jobs`, `serde_json`.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::lora_native::LoraParams;
use crate::merge_native::{MergeParams, NativeMergeMethod};
use crate::native_io::{sha256_file, validate_input_file, NResult};
use crate::production::{
    build_validated_production_record, EvaluationSummary, ProductionDatasetRef,
    ProductionParentRef, ProductionToolRef,
};
use crate::production_job::{production_job_folder, ProductionJobSpec};
use crate::server::RuntimeAppState;
use crate::train_native::TrainParams;

/// The bundled native tool id and its pinned version (`UNX-SEC-19`).
pub const NATIVE_TOOL_ID: &str = "nexus-native";
pub const NATIVE_TOOL_VERSION: &str = "0.1.0";

/// Default and floor for the merge sanity gate: the mean cosine of the merged
/// weights to the NEAREST-wrong parent. Measured W3 values: a good merge of
/// base + instruct 0.9990; random weights 0.0005. A caller may only tighten it.
pub const MERGE_MIN_MEAN_COSINE: f64 = 0.90;
/// The LoRA-merge gate: the written tensor must equal the exact result.
pub const LORA_MIN_COSINE_TO_EXACT: f64 = 0.99999;

/// Input marker for fuse models (validated and digested by `fuse_native`).
const FUSE_MODEL: &str = "fuse-model";

const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024 * 1024;

fn half() -> f64 {
    0.5
}
fn dflt_drop() -> f64 {
    0.3
}
fn one() -> f32 {
    1.0
}
fn g128() -> usize {
    128
}
fn dflt_hidden() -> usize {
    32
}
fn dflt_rank() -> usize {
    4
}
// `LoraTrain` defaults: the same as `nexus-runtime train-lora`.
fn dflt_lora_rank() -> usize {
    8
}
fn dflt_lora_alpha() -> f32 {
    16.0
}
fn dflt_lora_lr() -> f64 {
    1e-3
}
fn dflt_lora_steps() -> usize {
    100
}
fn dflt_lora_batch() -> usize {
    4
}
fn dflt_lora_seed() -> u64 {
    1
}
fn dflt_lora_dtype() -> String {
    "bf16".into()
}
fn dflt_lora_lifetime() -> i64 {
    168
}
// `Aggregate` defaults: the same as `nexus-runtime update aggregate`.
fn dflt_agg_method() -> String {
    "trimmed-mean".into()
}
fn dflt_agg_trim() -> f64 {
    0.2
}
fn dflt_agg_krum_f() -> usize {
    1
}
fn dflt_agg_rank() -> usize {
    8
}
fn dflt_agg_min_updates() -> usize {
    3
}
/// Most updates one aggregate job reads.
pub const MAX_AGGREGATE_UPDATES: usize = 256;
fn dflt_alpha() -> f32 {
    8.0
}
fn dflt_epochs() -> usize {
    30
}
fn dflt_lr() -> f32 {
    0.05
}
fn dflt_batch() -> usize {
    32
}

/// The work a native production job performs. Every field is bounded by
/// `NativeJob::validate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum NativeWork {
    /// Merge two checkpoints (TIES/DARE add a base as the third path).
    Merge {
        method: String,
        /// `[a, b]` or `[a, b, base]` for `ties` / `dare`.
        input_paths: Vec<String>,
        #[serde(default = "half")]
        t: f64,
        #[serde(default = "half")]
        density: f64,
        #[serde(default = "dflt_drop")]
        drop: f64,
        #[serde(default)]
        seed: u64,
        #[serde(default)]
        min_mean_cosine: Option<f64>,
    },
    /// Fuse 2..=8 same-architecture models (`fuse_native.rs`, mock audit
    /// MA-05/MA-11): linear, TIES and DARE take one weight per model, SLERP
    /// takes two models. Inputs are all `.safetensors` (single or sharded
    /// `*.safetensors.index.json`) or all `.gguf`; the output keeps the family.
    Fuse {
        method: String,
        input_paths: Vec<String>,
        /// One weight per input, each `0..=1`, summing to 1.
        weights: Vec<f64>,
        /// The base model for TIES and DARE.
        #[serde(default)]
        base_path: Option<String>,
        #[serde(default = "half")]
        density: f64,
        #[serde(default = "dflt_drop")]
        drop: f64,
        #[serde(default)]
        seed: u64,
        #[serde(default)]
        min_mean_cosine: Option<f64>,
        /// Also place the fused file in the models folder (as
        /// `<output_name>.<ext>`) so it can be chatted with or converted to
        /// `.nxm`. Never overwrites an existing file.
        #[serde(default)]
        publish: bool,
    },
    /// Fold a LoRA adapter into its base.
    LoraMerge {
        base_path: String,
        adapter_path: String,
        alpha: f32,
        #[serde(default = "one")]
        scale: f32,
    },
    /// Quantise through the bundled compiler: f16, q8_0, q4_0, ternary-*.
    Quantize {
        source_path: String,
        policy: String,
        #[serde(default = "g128")]
        group_size: usize,
        #[serde(default)]
        min_mean_cosine: Option<f64>,
        #[serde(default)]
        accept_low_fidelity: bool,
    },
    /// Train a small MLP classifier from scratch.
    Train {
        dataset_path: String,
        #[serde(default = "dflt_hidden")]
        hidden: usize,
        #[serde(default = "dflt_epochs")]
        epochs: usize,
        #[serde(default = "dflt_lr")]
        lr: f32,
        #[serde(default = "dflt_batch")]
        batch: usize,
        #[serde(default)]
        seed: u64,
    },
    /// Train a connector (projector or adapter) that joins an encoder to a
    /// language model, from precomputed feature/target pairs. The encoder and
    /// the language model are bound by digest and checked to be safetensors.
    Connector {
        connector_kind: String,
        encoder_path: String,
        language_model_path: String,
        dataset_path: String,
        #[serde(default = "dflt_hidden")]
        hidden: usize,
        #[serde(default = "dflt_rank")]
        rank: usize,
        #[serde(default = "dflt_alpha")]
        alpha: f32,
        #[serde(default = "dflt_epochs")]
        epochs: usize,
        #[serde(default = "dflt_lr")]
        lr: f32,
        #[serde(default = "dflt_batch")]
        batch: usize,
        #[serde(default)]
        seed: u64,
        #[serde(default)]
        min_cosine: Option<f64>,
    },
    /// LoRA training of a `.nexus` language model (NRT-9/NRT-10), written as a signed `.nxu` update that the
    /// runtime can install as a chat adapter (owner request 2026-11-30: the desktop app starts it). The inputs are
    /// the model, the JSONL training data and optionally held-out JSONL; see `lora_job.rs`.
    LoraTrain {
        model_path: String,
        dataset_path: String,
        #[serde(default)]
        eval_path: Option<String>,
        #[serde(default = "dflt_lora_rank")]
        rank: usize,
        #[serde(default = "dflt_lora_alpha")]
        alpha: f32,
        #[serde(default = "dflt_lora_lr")]
        lr: f64,
        #[serde(default = "dflt_lora_steps")]
        steps: usize,
        #[serde(default = "dflt_lora_batch")]
        batch: usize,
        #[serde(default)]
        roles: Vec<String>,
        #[serde(default = "dflt_lora_seed")]
        seed: u64,
        #[serde(default)]
        sweep: bool,
        #[serde(default)]
        max_resident_mb: Option<u64>,
        #[serde(default = "dflt_lora_dtype")]
        export_dtype: String,
        #[serde(default = "dflt_lora_lifetime")]
        lifetime_hours: i64,
        /// Differential privacy (NT-06 for the LLM trainer): the noise multiplier turns DP-SGD on; the clip norm
        /// (default 1.0) and delta (default 1e-5) apply only with it. Left out, the job trains without DP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dp_noise: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dp_clip: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dp_delta: Option<f64>,
        /// Privacy budget of the training data across DP runs (default 8). Only with `dp_noise`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dp_max_epsilon: Option<f64>,
    },
    /// Grow a GGUF model bigger (depth up-scaling, FFN widening or MoE up-cycling; `grow_native.rs`) as a runtime
    /// job, so the desktop app can start it (owner request 2026-11-30, "Bring all new features into the desktop
    /// app"). The plan is the same JSON as `nexus-runtime grow --plan`; its model paths are the job's inputs.
    Grow {
        plan: crate::grow_native::GrowPlan,
        /// Also place the grown `.gguf` in the models folder (never overwrites).
        #[serde(default)]
        publish: bool,
    },
    /// Combine received `.nxu` updates for a `.nexus` model into one new signed `.nxu` (roadmap NT-04; owner
    /// request 2026-11-30: the desktop app runs it). Every update is fully verified against the model first; the
    /// robust combination and the signing are the same as `nexus-runtime update aggregate` (`aggregate_job.rs`).
    Aggregate {
        model_path: String,
        update_paths: Vec<String>,
        /// The node's own trusted update (FLTrust weighting); optional.
        #[serde(default)]
        reference_path: Option<String>,
        #[serde(default = "dflt_agg_method")]
        method: String,
        #[serde(default = "dflt_agg_trim")]
        trim: f64,
        #[serde(default = "dflt_agg_krum_f")]
        krum_f: usize,
        #[serde(default = "dflt_agg_rank")]
        rank: usize,
        #[serde(default = "dflt_agg_min_updates")]
        min_updates: usize,
        #[serde(default)]
        max_rel_norm: Option<f64>,
    },
    /// LoRA fine-tune of a frozen native MLP.
    FineTune {
        base_path: String,
        dataset_path: String,
        #[serde(default = "dflt_rank")]
        rank: usize,
        #[serde(default = "dflt_alpha")]
        alpha: f32,
        #[serde(default = "dflt_epochs")]
        epochs: usize,
        #[serde(default = "dflt_lr")]
        lr: f32,
        #[serde(default = "dflt_batch")]
        batch: usize,
        #[serde(default)]
        seed: u64,
    },
}

/// A work order plus the parent licences the record needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeJob {
    pub work: NativeWork,
    /// SPDX id per input, in input order; missing entries are `NOASSERTION`.
    #[serde(default)]
    pub parent_licenses: Vec<String>,
    /// The consents a job on a person's voice or likeness trained under
    /// (`UNX-SEC-18`). The route checks each against the consent records
    /// before the job is created, links the job to them
    /// (`training_consent_link.rs`) so that a revocation quarantines its
    /// folder, and the production record names them. Empty for jobs on
    /// non-personal data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consent_record_ids: Vec<String>,
}

impl NativeWork {
    /// The stable op name.
    pub fn op(&self) -> &'static str {
        match self {
            NativeWork::Merge { .. } => "merge",
            NativeWork::Fuse { .. } => "fuse",
            NativeWork::LoraMerge { .. } => "lora-merge",
            NativeWork::Quantize { .. } => "quantise",
            NativeWork::Train { .. } => "train",
            NativeWork::FineTune { .. } => "fine-tune",
            NativeWork::Connector { .. } => "connector",
            NativeWork::LoraTrain { .. } => "lora-train",
            NativeWork::Grow { .. } => "grow",
            NativeWork::Aggregate { .. } => "aggregate",
        }
    }

    /// The settings of a `LoraTrain` work order (`None` for every other op).
    pub fn lora_settings(&self) -> Option<crate::lora_job::LoraJobSettings> {
        match self {
            NativeWork::LoraTrain {
                rank,
                alpha,
                lr,
                steps,
                batch,
                roles,
                seed,
                sweep,
                max_resident_mb,
                export_dtype,
                lifetime_hours,
                dp_noise,
                dp_clip,
                dp_delta,
                dp_max_epsilon,
                ..
            } => Some(crate::lora_job::LoraJobSettings {
                rank: *rank,
                alpha: *alpha,
                lr: *lr,
                steps: *steps,
                batch: *batch,
                roles: roles.clone(),
                seed: *seed,
                sweep: *sweep,
                max_resident_mb: *max_resident_mb,
                export_dtype: export_dtype.clone(),
                lifetime_hours: *lifetime_hours,
                dp: dp_noise.map(|n| crate::dp::DpParams {
                    noise_multiplier: n,
                    clip_norm: dp_clip.unwrap_or(1.0),
                    delta: dp_delta.unwrap_or(1e-5),
                }),
                dp_max_epsilon: *dp_max_epsilon,
                dp_ledger_dir: None,
                max_seq: None,
                receipt: None,
            }),
            _ => None,
        }
    }

    /// The settings of an `Aggregate` work order (`None` for every other op).
    pub fn aggregate_settings(&self) -> Option<crate::aggregate_job::AggregateSettings> {
        match self {
            NativeWork::Aggregate {
                method,
                trim,
                krum_f,
                rank,
                min_updates,
                max_rel_norm,
                ..
            } => Some(crate::aggregate_job::AggregateSettings {
                method: method.clone(),
                trim: *trim,
                krum_f: *krum_f,
                rank: *rank,
                min_updates: *min_updates,
                max_rel_norm: *max_rel_norm,
                ..Default::default()
            }),
            _ => None,
        }
    }

    /// The production job kind this op belongs to.
    pub fn job_kind(&self) -> crate::production_job::ProductionJobKind {
        use crate::production_job::ProductionJobKind as K;
        match self {
            NativeWork::Merge { .. }
            | NativeWork::Fuse { .. }
            | NativeWork::LoraMerge { .. }
            | NativeWork::Grow { .. } => K::Merge,
            NativeWork::Quantize { .. } => K::Quantize,
            NativeWork::Train { .. } => K::Train,
            NativeWork::FineTune { .. }
            | NativeWork::Connector { .. }
            | NativeWork::LoraTrain { .. }
            | NativeWork::Aggregate { .. } => K::FineTune,
        }
    }

    /// The input files in the order their digests are declared, with the
    /// extension each must have.
    pub fn input_files(&self) -> Vec<(&str, &'static str)> {
        match self {
            NativeWork::Merge { input_paths, .. } => input_paths
                .iter()
                .map(|p| (p.as_str(), "safetensors"))
                .collect(),
            // `FUSE_MODEL` inputs are validated and digested by `fuse_native`
            // (safetensors, sharded safetensors or GGUF), base model last.
            NativeWork::Fuse {
                input_paths,
                base_path,
                ..
            } => input_paths
                .iter()
                .chain(base_path.iter())
                .map(|p| (p.as_str(), FUSE_MODEL))
                .collect(),
            NativeWork::LoraMerge {
                base_path,
                adapter_path,
                ..
            } => {
                vec![
                    (base_path.as_str(), "safetensors"),
                    (adapter_path.as_str(), "safetensors"),
                ]
            }
            NativeWork::Quantize { source_path, .. } => vec![(source_path.as_str(), "safetensors")],
            NativeWork::Train { dataset_path, .. } => vec![(dataset_path.as_str(), "jsonl")],
            NativeWork::FineTune {
                base_path,
                dataset_path,
                ..
            } => {
                vec![
                    (base_path.as_str(), "safetensors"),
                    (dataset_path.as_str(), "jsonl"),
                ]
            }
            NativeWork::Connector {
                encoder_path,
                language_model_path,
                dataset_path,
                ..
            } => vec![
                (encoder_path.as_str(), "safetensors"),
                (language_model_path.as_str(), "safetensors"),
                (dataset_path.as_str(), "jsonl"),
            ],
            // SECURITY: the model must be a `.nexus` file and the data JSONL; each is validated and digested by
            // the runner like every other input (CWE-22, CWE-59, CWE-345).
            NativeWork::LoraTrain {
                model_path,
                dataset_path,
                eval_path,
                ..
            } => {
                let mut v = vec![
                    (model_path.as_str(), "nexus"),
                    (dataset_path.as_str(), "jsonl"),
                ];
                if let Some(e) = eval_path {
                    v.push((e.as_str(), "jsonl"));
                }
                v
            }
            // SECURITY: every model the plan reads (base first, de-duplicated) is a declared, digested input,
            // validated like a fuse input: regular GGUF file or Ollama blob, no link, size-capped (CWE-22, CWE-59).
            NativeWork::Grow { plan, .. } => {
                let mut v: Vec<(&str, &'static str)> = vec![(plan.base.as_str(), FUSE_MODEL)];
                let extra: Vec<&String> = match plan.method {
                    crate::grow_native::GrowMethod::Depth => {
                        plan.segments.iter().map(|s| &s.model).collect()
                    }
                    crate::grow_native::GrowMethod::Widen => {
                        plan.ffn_sources.iter().map(|s| &s.model).collect()
                    }
                    crate::grow_native::GrowMethod::Moe => plan.experts.iter().collect(),
                };
                for p in extra {
                    if !v.iter().any(|(q, _)| *q == p.as_str()) {
                        v.push((p.as_str(), FUSE_MODEL));
                    }
                }
                v
            }
            // SECURITY: the model is a `.nexus` file and every update a `.nxu`; each is validated (regular file, no
            // link, size-capped) and digested by the runner, and the job reads only those copies (CWE-22, CWE-59).
            // Order: model, updates, then the optional reference.
            NativeWork::Aggregate {
                model_path,
                update_paths,
                reference_path,
                ..
            } => {
                let mut v = vec![(model_path.as_str(), "nexus")];
                v.extend(update_paths.iter().map(|p| (p.as_str(), "nxu")));
                if let Some(r) = reference_path {
                    v.push((r.as_str(), "nxu"));
                }
                v
            }
        }
    }

    /// `(parameters, tensor bytes)` of the model a merge, fuse or LoRA merge writes, read from the tensor table of
    /// its first input (for a LoRA merge that is the base). `None` for every other op: a grow job checks its own
    /// plan (`grow_native`), and training is checked by its disk budget.
    ///
    /// # Errors
    /// The path is refused, or the file is not a readable model.
    pub fn planned_model_size(&self) -> NResult<Option<(u64, u64)>> {
        let first = match self {
            NativeWork::Merge { input_paths, .. } | NativeWork::Fuse { input_paths, .. } => {
                input_paths.first()
            }
            NativeWork::LoraMerge { base_path, .. } => Some(base_path),
            _ => return Ok(None),
        };
        let first = first.ok_or("no inputs")?;
        // SECURITY: a regular file with an allowed name and no link, before it is opened (CWE-22, CWE-59).
        let (path, family) = crate::fuse_native::validate_model_path(first)?;
        crate::fuse_native::planned_size(&path, family).map(Some)
    }

    /// File extension of the produced artefact.
    fn output_ext(&self) -> &'static str {
        match self {
            NativeWork::Quantize { .. } => "nexus",
            NativeWork::LoraTrain { .. } | NativeWork::Aggregate { .. } => "nxu",
            NativeWork::Grow { .. } => "gguf",
            NativeWork::Fuse { input_paths, .. } => {
                let gguf = input_paths
                    .first()
                    .map(|p| {
                        let p = p.trim().to_ascii_lowercase();
                        let file = p.rsplit(['/', '\\']).next().unwrap_or("").to_string();
                        p.ends_with(".gguf") || crate::fuse_native::is_ollama_blob_name(&file)
                    })
                    .unwrap_or(false);
                if gguf {
                    "gguf"
                } else {
                    "safetensors"
                }
            }
            _ => "safetensors",
        }
    }

    /// Structural and range validation, no file access (`CWE-20`).
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            NativeWork::Merge {
                method,
                input_paths,
                t,
                density,
                drop,
                seed,
                min_mean_cosine,
            } => {
                let m = NativeMergeMethod::parse(method).ok_or("unknown-merge-method")?;
                let want = if m.needs_base() { 3 } else { 2 };
                if input_paths.len() != want {
                    return Err("merge-input-count-mismatch");
                }
                MergeParams {
                    method: m,
                    t: *t,
                    density: *density,
                    drop: *drop,
                    seed: *seed,
                }
                .validate()?;
                if let Some(c) = min_mean_cosine {
                    if !(0.0..=1.0).contains(c) {
                        return Err("min-mean-cosine-out-of-range");
                    }
                }
            }
            NativeWork::Fuse {
                method,
                input_paths,
                weights,
                base_path,
                density,
                drop,
                seed,
                min_mean_cosine,
                ..
            } => {
                let m = NativeMergeMethod::parse(method).ok_or("unknown-merge-method")?;
                if input_paths.len() != weights.len() {
                    return Err("fuse-weight-count-mismatch");
                }
                crate::fuse_native::FuseParams {
                    method: m,
                    weights: weights.clone(),
                    density: *density,
                    drop: *drop,
                    seed: *seed,
                }
                .validate(base_path.is_some())?;
                if let Some(c) = min_mean_cosine {
                    if !(0.0..=1.0).contains(c) {
                        return Err("min-mean-cosine-out-of-range");
                    }
                }
            }
            NativeWork::LoraMerge { alpha, scale, .. } => {
                LoraParams {
                    alpha: *alpha,
                    scale: *scale,
                }
                .validate()?;
            }
            NativeWork::Quantize {
                policy,
                group_size,
                min_mean_cosine,
                ..
            } => {
                if crate::quantize_native::parse_policy(policy).is_none() {
                    return Err("unknown-quant-policy");
                }
                if !(1..=4096).contains(group_size) {
                    return Err("group-size-out-of-range");
                }
                if let Some(c) = min_mean_cosine {
                    if !(0.0..=1.0).contains(c) {
                        return Err("min-mean-cosine-out-of-range");
                    }
                }
            }
            NativeWork::Train {
                hidden,
                epochs,
                lr,
                batch,
                seed,
                ..
            } => {
                TrainParams {
                    hidden: *hidden,
                    rank: 1,
                    alpha: 1.0,
                    epochs: *epochs,
                    lr: *lr,
                    batch: *batch,
                    seed: *seed,
                    dp: None,
                    max_steps: None,
                }
                .validate()?;
            }
            NativeWork::FineTune {
                rank,
                alpha,
                epochs,
                lr,
                batch,
                seed,
                ..
            } => {
                TrainParams {
                    hidden: 1,
                    rank: *rank,
                    alpha: *alpha,
                    epochs: *epochs,
                    lr: *lr,
                    batch: *batch,
                    seed: *seed,
                    dp: None,
                    max_steps: None,
                }
                .validate()?;
            }
            // SECURITY: every LoRA setting is allow-listed before the job is accepted (CWE-20, CWE-400).
            NativeWork::LoraTrain {
                dp_noise,
                dp_clip,
                dp_delta,
                dp_max_epsilon,
                ..
            } => {
                // SECURITY: a clip or delta without the noise multiplier would look private but train without DP;
                // refuse it so nobody gets a silent non-DP update (fail closed, CWE-693).
                if dp_noise.is_none()
                    && (dp_clip.is_some() || dp_delta.is_some() || dp_max_epsilon.is_some())
                {
                    return Err("lora-dp-noise-missing");
                }
                self.lora_settings()
                    .ok_or("lora-settings-missing")?
                    .validate()?;
            }
            // SECURITY: the plan's ranges (segments, sources, experts, router) are checked before any file is read
            // (CWE-20); `nxm:` component sources need a store and are refused here (job inputs are plain files).
            // SECURITY: settings allow-listed and the update count capped before any file is read (CWE-20, CWE-400).
            NativeWork::Aggregate {
                update_paths,
                reference_path,
                ..
            } => {
                self.aggregate_settings()
                    .ok_or("aggregate-settings-missing")?
                    .validate()
                    .map_err(|_| "aggregate-settings-out-of-range")?;
                if update_paths.len() < 3 || update_paths.len() > MAX_AGGREGATE_UPDATES {
                    return Err("an aggregate needs 3 to 256 updates");
                }
                let mut seen = std::collections::BTreeSet::new();
                if !update_paths.iter().all(|p| seen.insert(p.as_str())) {
                    return Err("an update is listed twice");
                }
                if reference_path.as_deref().is_some_and(|r| seen.contains(r)) {
                    return Err("the reference update is also an input");
                }
            }
            NativeWork::Grow { plan, .. } => {
                plan.validate()?;
                if plan.model_paths().len() > 64 {
                    return Err("a grow may read at most 64 distinct models");
                }
                if plan
                    .model_paths()
                    .iter()
                    .any(|p| !std::path::Path::new(p).is_absolute())
                {
                    return Err("grow model paths must be absolute files");
                }
            }
            NativeWork::Connector {
                connector_kind,
                hidden,
                rank,
                alpha,
                epochs,
                lr,
                batch,
                seed,
                min_cosine,
                ..
            } => {
                let kind = crate::connector_native::Kind::parse(connector_kind)
                    .ok_or("unknown-connector-kind")?;
                crate::connector_native::ConnectorParams {
                    kind,
                    hidden: *hidden,
                    rank: *rank,
                    alpha: *alpha,
                    epochs: *epochs,
                    lr: *lr,
                    batch: *batch,
                    seed: *seed,
                }
                .validate()?;
                if let Some(c) = min_cosine {
                    if !(0.0..=1.0).contains(c) {
                        return Err("min-cosine-out-of-range");
                    }
                }
            }
        }
        Ok(())
    }
}

impl NativeJob {
    /// Full validation at submit: structure, ranges, the files exist and are
    /// acceptable inputs, and the declared digest count matches.
    pub fn validate_for_submit(&self, input_digests: &[String]) -> Result<(), &'static str> {
        self.work.validate()?;
        let files = self.work.input_files();
        if input_digests.len() != files.len() {
            return Err("native-input-digest-count-mismatch");
        }
        if self.parent_licenses.len() > files.len()
            || self
                .parent_licenses
                .iter()
                .any(|l| l.len() > 64 || l.chars().any(|c| c.is_control()))
        {
            return Err("invalid-parent-licenses");
        }
        for (p, ext) in files {
            if ext == FUSE_MODEL {
                let (path, _) = crate::fuse_native::validate_model_path(p)
                    .map_err(|_| "native-input-refused")?;
                let bytes =
                    crate::fuse_native::model_bytes(&path).map_err(|_| "native-input-refused")?;
                if bytes > crate::fuse_native::MAX_FUSE_MODEL_BYTES {
                    return Err("native-input-refused");
                }
                continue;
            }
            let cap = if ext == "jsonl" {
                crate::train_native::MAX_DATASET_BYTES
            } else {
                MAX_CHECKPOINT_BYTES
            };
            validate_input_file(p, ext, cap).map_err(|_| "native-input-refused")?;
        }
        Ok(())
    }
}

/// Applies the person's growth limits to a planned merge result before a byte is written.
///
/// * `size` - `(parameters, tensor bytes)` from [`NativeWork::planned_model_size`].
/// * `limits` - the runtime's live policy; `Err` when the policy file is broken.
/// * `out_dir` - a folder on the drive the result is written to.
///
/// # Security
/// `CWE-770`, NIST SC-5: a merge cannot pass the parameter cap, the storage cap or the free-disk floor.
/// `CWE-636`: a broken policy refuses the merge instead of running it without limits.
pub fn check_merge_limits(
    size: (u64, u64),
    limits: &Result<crate::growth_limits::GrowthLimits, String>,
    out_dir: &Path,
) -> NResult<()> {
    let limits = limits.as_ref().map_err(|_| {
        "merge refused: the growth limits policy is invalid; fix it with POST /v1/nexus/growth/limits or `nexus-runtime growth-limits`"
            .to_string()
    })?;
    limits.check_merged(
        size.0,
        size.1,
        crate::growth_limits::free_disk_bytes(out_dir),
    )
}

/// The tool identity of the bundled native backend.
pub fn native_tool() -> ProductionToolRef {
    ProductionToolRef {
        id: NATIVE_TOOL_ID.to_string(),
        version: NATIVE_TOOL_VERSION.to_string(),
        spdx_license: "MIT OR Apache-2.0".to_string(),
        connection_mode: "bundled-permissive-native".to_string(),
    }
}

/// The outcome the runner persists.
struct Outcome {
    report: serde_json::Value,
    /// `pass` or `hold` and the gate's one-line reason.
    verdict: String,
    reason: Option<String>,
    base_score: f64,
    output_score: f64,
    weight_cosine: Option<f64>,
    metric: &'static str,
    not_measured: Vec<String>,
    output_sha256: String,
    /// The user explicitly accepted a below-threshold result (quantise only).
    accepted_below: bool,
    /// Dataset inputs (indices into the input list) for the record.
    dataset_inputs: Vec<usize>,
}

fn finite(x: f64) -> Option<f64> {
    if x.is_finite() {
        Some(x)
    } else {
        None
    }
}

/// Executes the work synchronously (blocking thread). `out` is the artefact
/// path inside the job folder.
fn execute(
    job: &NativeJob,
    inputs: &[PathBuf],
    out: &Path,
    models_dir: &Path,
    job_id: &str,
    caps: &crate::production_job::ProductionCaps,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<Outcome> {
    let max_bytes = caps.disk_mb.saturating_mul(1024 * 1024);
    let mem_budget = caps.memory_mb.saturating_mul(1024 * 1024);
    // Memory pre-check: a merge holds about ten f32 copies of its largest tensor.
    let mem_check = |elements: usize, copies: usize| -> NResult<()> {
        if (elements as u64)
            .saturating_mul(4)
            .saturating_mul(copies as u64)
            > mem_budget
        {
            return Err("memory-cap-exceeded".into());
        }
        Ok(())
    };
    match &job.work {
        NativeWork::Merge {
            method,
            t,
            density,
            drop,
            seed,
            min_mean_cosine,
            ..
        } => {
            let m = NativeMergeMethod::parse(method).ok_or("unknown-merge-method")?;
            let params = MergeParams {
                method: m,
                t: *t,
                density: *density,
                drop: *drop,
                seed: *seed,
            };
            let probe = crate::native_io::StSource::open(&inputs[0])?;
            mem_check(probe.max_elements(), 10)?;
            drop_probe(probe);
            let base = if m.needs_base() {
                Some(inputs[2].as_path())
            } else {
                None
            };
            let rep = crate::merge_native::run_merge(
                &inputs[0], &inputs[1], base, &params, out, max_bytes, stop,
            )?;
            let measured = finite(rep.mean_cosine_to_a.min(rep.mean_cosine_to_b));
            let threshold = MERGE_MIN_MEAN_COSINE.max(min_mean_cosine.unwrap_or(0.0));
            let gate = crate::fidelity_gate::evaluate("merge", measured, Some(threshold))?;
            let mut verdict = gate.verdict.clone();
            let mut reason = gate.reason.clone();
            if rep.non_finite > 0 {
                verdict = "hold".into();
                reason = Some(format!(
                    "the merged weights contain {} non-finite values",
                    rep.non_finite
                ));
            }
            Ok(Outcome {
                report: serde_json::json!({
                    "op": "merge", "method": rep.method, "tensors": rep.tensors, "parameters": rep.parameters,
                    "mean_cosine_to_a": finite(rep.mean_cosine_to_a), "mean_cosine_to_b": finite(rep.mean_cosine_to_b),
                    "worst_cosine": finite(rep.worst_cosine), "non_finite": rep.non_finite,
                    "gate_threshold": threshold, "t": t, "density": density, "drop": drop, "seed": seed,
                }),
                verdict,
                reason,
                base_score: 1.0,
                output_score: measured.unwrap_or(0.0),
                weight_cosine: measured,
                metric: "merge-weight-cosine-to-nearest-parent",
                not_measured: vec![
                    "generation-quality".into(),
                    "perplexity".into(),
                    "downstream-task-behaviour".into(),
                ],
                output_sha256: rep.output_sha256,
                accepted_below: false,
                dataset_inputs: vec![],
            })
        }
        NativeWork::Fuse {
            method,
            input_paths,
            weights,
            base_path,
            density,
            drop,
            seed,
            min_mean_cosine,
            ..
        } => {
            let m = NativeMergeMethod::parse(method).ok_or("unknown-merge-method")?;
            let params = crate::fuse_native::FuseParams {
                method: m,
                weights: weights.clone(),
                density: *density,
                drop: *drop,
                seed: *seed,
            };
            let mut models = Vec::with_capacity(inputs.len());
            for p in inputs {
                models.push(crate::fuse_native::validate_model_path(
                    &p.to_string_lossy(),
                )?);
            }
            let base = if base_path.is_some() {
                models.pop()
            } else {
                None
            };
            if models.len() != input_paths.len() {
                return Err("fuse-input-count-mismatch".into());
            }
            // One f32 copy per model, the base, the result and its rounded copy.
            mem_check(
                crate::fuse_native::max_tensor_elements(&models)?,
                models.len() + 3,
            )?;
            let rep = crate::fuse_native::run_fuse(
                &models,
                base.as_ref(),
                &params,
                out,
                max_bytes,
                stop,
            )?;
            let measured = finite(
                rep.mean_cosine_to_parents
                    .iter()
                    .copied()
                    .fold(f64::INFINITY, f64::min),
            );
            let threshold = MERGE_MIN_MEAN_COSINE.max(min_mean_cosine.unwrap_or(0.0));
            let gate = crate::fidelity_gate::evaluate("merge", measured, Some(threshold))?;
            let mut verdict = gate.verdict.clone();
            let mut reason = gate.reason.clone();
            if rep.non_finite > 0 {
                verdict = "hold".into();
                reason = Some(format!(
                    "the fused weights contain {} non-finite values",
                    rep.non_finite
                ));
            }
            Ok(Outcome {
                report: serde_json::json!({
                    "op": "fuse", "method": rep.method, "family": rep.family.ext(), "models": rep.models,
                    "weights": weights, "tensors": rep.tensors, "parameters": rep.parameters,
                    "mean_cosine_to_parents": rep.mean_cosine_to_parents.iter().map(|c| finite(*c)).collect::<Vec<_>>(),
                    "worst_cosine": finite(rep.worst_cosine), "non_finite": rep.non_finite,
                    "output_bytes": rep.output_bytes, "gate_threshold": threshold,
                    "density": density, "drop": drop, "seed": seed,
                }),
                verdict,
                reason,
                base_score: 1.0,
                output_score: measured.unwrap_or(0.0),
                weight_cosine: measured,
                metric: "merge-weight-cosine-to-nearest-parent",
                not_measured: vec![
                    "generation-quality".into(),
                    "perplexity".into(),
                    "downstream-task-behaviour".into(),
                ],
                output_sha256: rep.output_sha256,
                accepted_below: false,
                dataset_inputs: vec![],
            })
        }
        NativeWork::LoraMerge { alpha, scale, .. } => {
            let params = LoraParams {
                alpha: *alpha,
                scale: *scale,
            };
            let probe = crate::native_io::StSource::open(&inputs[0])?;
            mem_check(probe.max_elements(), 6)?;
            drop_probe(probe);
            let rep = crate::lora_native::run_lora_merge(
                &inputs[0], &inputs[1], &params, out, max_bytes, stop,
            )?;
            let gate = crate::fidelity_gate::evaluate(
                "lora-merge",
                finite(rep.mean_cosine_to_exact),
                Some(LORA_MIN_COSINE_TO_EXACT),
            )?;
            let mut verdict = gate.verdict.clone();
            let mut reason = gate.reason.clone();
            if rep.non_finite > 0 {
                verdict = "hold".into();
                reason = Some(format!(
                    "the merged weights contain {} non-finite values",
                    rep.non_finite
                ));
            }
            Ok(Outcome {
                report: serde_json::json!({
                    "op": "lora-merge", "tensors": rep.tensors, "merged_tensors": rep.merged_tensors,
                    "rank": rep.rank, "mean_cosine_to_exact": finite(rep.mean_cosine_to_exact),
                    "max_relative_error": finite(rep.max_relative_error),
                    "mean_delta_ratio": finite(rep.mean_delta_ratio), "non_finite": rep.non_finite,
                    "alpha": alpha, "scale": scale,
                }),
                verdict,
                reason,
                base_score: 1.0,
                output_score: finite(rep.mean_cosine_to_exact).unwrap_or(0.0),
                weight_cosine: finite(rep.mean_cosine_to_exact),
                metric: "lora-merge-agreement-with-exact-result",
                not_measured: vec![
                    "generation-quality".into(),
                    "downstream-task-behaviour".into(),
                ],
                output_sha256: rep.output_sha256,
                accepted_below: false,
                dataset_inputs: vec![],
            })
        }
        NativeWork::Quantize {
            policy,
            group_size,
            min_mean_cosine,
            accept_low_fidelity,
            ..
        } => {
            let rep = crate::quantize_native::run_quantize(
                &inputs[0],
                out,
                policy,
                *group_size,
                *min_mean_cosine,
                *accept_low_fidelity,
                models_dir,
                job_id,
                max_bytes,
            );
            let r = rep?;
            let held = r.verdict == "hold";
            Ok(Outcome {
                report: serde_json::json!({
                    "op": "quantise", "policy": r.policy, "mean_cosine": r.mean_cosine, "mean_mse": r.mean_mse,
                    "compression_ratio": r.compression_ratio, "source_bytes": r.source_bytes,
                    "output_bytes": r.output_bytes, "gate_verdict": r.verdict, "gate_threshold": r.threshold,
                }),
                verdict: if held { "hold".into() } else { "pass".into() },
                reason: r.reason.clone(),
                base_score: 1.0,
                output_score: r.mean_cosine.unwrap_or(0.0),
                weight_cosine: r.mean_cosine,
                metric: "quantisation-mean-cosine",
                not_measured: vec![
                    "generation-quality".into(),
                    "latency".into(),
                    "downstream-task-behaviour".into(),
                ],
                output_sha256: r.output_sha256,
                accepted_below: r.verdict == "hold-accepted",
                dataset_inputs: vec![],
            })
        }
        NativeWork::Train {
            hidden,
            epochs,
            lr,
            batch,
            seed,
            ..
        } => {
            let params = TrainParams {
                hidden: *hidden,
                rank: 1,
                alpha: 1.0,
                epochs: *epochs,
                lr: *lr,
                batch: *batch,
                seed: *seed,
                dp: None,
                max_steps: None,
            };
            let rep = crate::train_native::run_train(&inputs[0], &params, out, max_bytes, stop)?;
            Ok(train_outcome(&rep, false))
        }
        NativeWork::FineTune {
            rank,
            alpha,
            epochs,
            lr,
            batch,
            seed,
            ..
        } => {
            let params = TrainParams {
                hidden: 1,
                rank: *rank,
                alpha: *alpha,
                epochs: *epochs,
                lr: *lr,
                batch: *batch,
                seed: *seed,
                dp: None,
                max_steps: None,
            };
            let rep = crate::train_native::run_finetune(
                &inputs[0], &inputs[1], &params, out, max_bytes, stop,
            )?;
            Ok(train_outcome(&rep, true))
        }
        NativeWork::Grow { plan, .. } => {
            // SECURITY: the plan reads the runner's validated, digested copies of its inputs, never the request's
            // strings: each plan path is swapped for the input at the same position (CWE-345, CWE-367).
            let declared: Vec<String> = job
                .work
                .input_files()
                .iter()
                .map(|(p, _)| p.to_string())
                .collect();
            if declared.len() != inputs.len() {
                return Err("grow-input-count-mismatch".into());
            }
            let swap = |s: &str| -> String {
                declared
                    .iter()
                    .position(|d| d == s)
                    .map(|i| inputs[i].to_string_lossy().into_owned())
                    .unwrap_or_else(|| s.to_string())
            };
            let mut plan = plan.clone();
            plan.base = swap(&plan.base);
            for seg in &mut plan.segments {
                seg.model = swap(&seg.model);
            }
            for f in &mut plan.ffn_sources {
                f.model = swap(&f.model);
            }
            for e in &mut plan.experts {
                *e = swap(e);
            }
            // SECURITY: the person's growth limits (parameter cap, storage cap, free-disk floor) apply to jobs as
            // to the command line (owner rule 2026-11-30); a broken policy refuses the job (fail closed, CWE-636).
            let (limits, _) = crate::growth_limits::resolve(None, &Default::default())?;
            let gate = crate::grow_native::GrowGate {
                limits: &limits,
                existing_bytes: 0,
            };
            let rep =
                crate::grow_native::run_grow_capped(&plan, out, max_bytes, Some(&gate), stop)?;
            Ok(Outcome {
                report: serde_json::to_value(&rep).unwrap_or_default(),
                // A finished grow is kept: what it changes is measured (parameters, kinship, function-preserving)
                // and reported; quality needs training afterwards, which the notes say.
                verdict: "pass".to_string(),
                reason: None,
                base_score: rep.base_parameters as f64,
                output_score: rep.output_parameters as f64,
                weight_cosine: rep.kinship.iter().map(|k| k.cosine).reduce(f64::min),
                metric: "grow-output-parameters",
                not_measured: vec![
                    "generation-quality".into(),
                    "perplexity".into(),
                    "downstream-task-behaviour".into(),
                ],
                output_sha256: rep.output_sha256.clone(),
                accepted_below: false,
                dataset_inputs: vec![],
            })
        }
        NativeWork::Aggregate {
            update_paths,
            reference_path,
            ..
        } => {
            use crate::lora_overlay::{file_sha256, NexusBase};
            let settings = job
                .work
                .aggregate_settings()
                .ok_or("aggregate-settings-missing")?;
            if inputs.len() != 1 + update_paths.len() + usize::from(reference_path.is_some()) {
                return Err("aggregate-input-count-mismatch".into());
            }
            // SECURITY: the node's own signing keys (owner-only files, created if missing); never a request value.
            // Ed25519 and ML-DSA-65 together, as on the command line (format v2, FIPS 204, NIST SC-13).
            let key = crate::nxu::default_key_path()
                .ok_or("no signing key path on this machine; set the runtime's key file")?;
            let signing = crate::nxu::load_update_key(&key)
                .map_err(|_| "the signing key could not be loaded or created".to_string())?;
            if let Some(r) = stop() {
                return Err(r.into());
            }
            // SECURITY: the base is the runner's validated copy of the model; its own hash and shapes are what
            // every update is checked against (CWE-345).
            let file = nexus_ollama::NexusFile::open(&inputs[0])
                .map_err(|_| "the model is not a readable .nexus file".to_string())?;
            let base = NexusBase::new(
                &file,
                file_sha256(&inputs[0]).map_err(|_| "the model could not be read".to_string())?,
            );
            let arch = base.arch_id().to_string();
            let n = update_paths.len();
            let files: Vec<PathBuf> = inputs[1..=n].to_vec();
            // Refused files are reported by the name the person chose, not the runner's copy.
            let labels: Vec<String> = update_paths
                .iter()
                .map(|p| {
                    Path::new(p)
                        .file_name()
                        .map(|x| x.to_string_lossy().to_string())
                        .unwrap_or_default()
                })
                .collect();
            let reference = if reference_path.is_some() {
                inputs.get(n + 1).map(PathBuf::as_path)
            } else {
                None
            };
            let combined = crate::aggregate_job::combine_updates(
                &base, &arch, &files, &labels, reference, &settings, &signing,
            )?;
            if combined.bytes.len() as u64 > max_bytes {
                return Err("the combined update is larger than the disk cap".into());
            }
            crate::nxu::write_update_file(out, &combined.bytes)?;
            let counted = combined.report["counted"].as_u64().unwrap_or(0) as f64;
            Ok(Outcome {
                report: combined.report,
                // Only a result the verifier accepted is written, and `aggregate` refuses a round with fewer than
                // `min_updates` counted; whether it helps the model is the keep gate's job afterwards (design 7.3).
                verdict: "pass".to_string(),
                reason: None,
                base_score: n as f64,
                output_score: counted,
                weight_cosine: None,
                metric: "aggregate-updates-counted",
                not_measured: vec!["generation-quality".into(), "held-out-loss".into()],
                output_sha256: sha256_file(out)?,
                accepted_below: false,
                dataset_inputs: vec![],
            })
        }
        NativeWork::LoraTrain { eval_path, .. } => {
            let settings = job.work.lora_settings().ok_or("lora-settings-missing")?;
            // SECURITY: the node's own signing key (owner-only file, created if missing); never a request value.
            let key = crate::nxu::default_key_path()
                .ok_or("no signing key path on this machine; set the runtime's key file")?;
            let eval = if eval_path.is_some() {
                inputs.get(2).map(PathBuf::as_path)
            } else {
                None
            };
            // A `.nxu` is small, but the trainer holds the base: refuse a base the memory cap cannot hold resident
            // unless sweeping is allowed (the trainer re-checks with its own estimate).
            let mut settings = settings;
            if settings.max_resident_mb.is_none() {
                settings.max_resident_mb = Some(caps.memory_mb.max(1));
            }
            let rep = crate::lora_job::train_lora_job(
                &inputs[0],
                &inputs[1],
                eval,
                out,
                &key,
                &settings,
                stop,
                &|_, _, _| {},
            )?;
            if (rep.bytes as u64) > max_bytes {
                return Err("the update is larger than the disk cap".into());
            }
            // Gate: with held-out data, the loss must not get worse (5 % noise allowance); without it, the
            // training loss must have dropped. Nothing is committed on a hold (UNX-QA-10).
            let (before, after, metric) = match (rep.eval_loss_before, rep.eval_loss_after) {
                (Some(b), Some(a)) => (b, a, "lora-held-out-loss"),
                _ => (
                    rep.first_loss.unwrap_or(f64::NAN),
                    rep.last_loss.unwrap_or(f64::NAN),
                    "lora-training-loss",
                ),
            };
            let improved = before.is_finite() && after.is_finite() && after <= before * 1.05;
            let (verdict, reason) = if improved {
                ("pass".to_string(), None)
            } else {
                (
                    "hold".to_string(),
                    Some(format!(
                        "the {} went from {before:.4} to {after:.4}; nothing was kept (try more data, fewer steps or a lower learning rate)",
                        if metric == "lora-held-out-loss" { "held-out loss" } else { "training loss" }
                    )),
                )
            };
            let output_sha256 = sha256_file(out)?;
            let dataset_inputs = if eval_path.is_some() {
                vec![1, 2]
            } else {
                vec![1]
            };
            Ok(Outcome {
                report: serde_json::to_value(&rep).unwrap_or_default(),
                verdict,
                reason,
                base_score: before,
                output_score: after,
                weight_cosine: None,
                metric,
                not_measured: vec![
                    "generation-quality".into(),
                    "downstream-task-behaviour".into(),
                ],
                output_sha256,
                accepted_below: false,
                dataset_inputs,
            })
        }
        NativeWork::Connector {
            connector_kind,
            hidden,
            rank,
            alpha,
            epochs,
            lr,
            batch,
            seed,
            min_cosine,
            ..
        } => {
            // SECURITY: the encoder and the language model are only bound by
            // digest; confirm both are real safetensors so a connector cannot
            // claim parents that are not models (CWE-345, UNX-D18).
            drop_probe(
                crate::native_io::StSource::open(&inputs[0])
                    .map_err(|_| "encoder is not a safetensors file".to_string())?,
            );
            drop_probe(
                crate::native_io::StSource::open(&inputs[1])
                    .map_err(|_| "language model is not a safetensors file".to_string())?,
            );
            let kind = crate::connector_native::Kind::parse(connector_kind)
                .ok_or("unknown-connector-kind")?;
            let params = crate::connector_native::ConnectorParams {
                kind,
                hidden: *hidden,
                rank: *rank,
                alpha: *alpha,
                epochs: *epochs,
                lr: *lr,
                batch: *batch,
                seed: *seed,
            };
            let rep =
                crate::connector_native::run_connector(&inputs[2], &params, out, max_bytes, stop)?;
            Ok(connector_outcome(&rep, *min_cosine))
        }
    }
}

/// The connector gate: held-out mean cosine must clear the floor (a caller can
/// only raise it), improve on the untrained start and beat the constant
/// mean-target baseline by a margin.
fn connector_outcome(
    rep: &crate::connector_native::ConnectorReport,
    min_cosine: Option<f64>,
) -> Outcome {
    use crate::connector_native::{BASELINE_MARGIN, MIN_CONNECTOR_COSINE};
    let floor = MIN_CONNECTOR_COSINE.max(min_cosine.unwrap_or(0.0));
    let after = finite(rep.cosine_after);
    let pass = after.is_some_and(|a| {
        a >= floor && a > rep.cosine_before && a > rep.baseline_cosine + BASELINE_MARGIN
    });
    let reason = if pass {
        None
    } else {
        Some(format!(
            "the held-out check failed: mean cosine {:.4} -> {:.4}, constant baseline {:.4}, required at least {:.2}",
            rep.cosine_before, rep.cosine_after, rep.baseline_cosine, floor
        ))
    };
    Outcome {
        report: serde_json::json!({
            "op": "connector", "connector_kind": rep.kind, "rows_train": rep.rows_train, "rows_val": rep.rows_val,
            "dim_in": rep.dim_in, "dim_out": rep.dim_out, "parameters_trained": rep.parameters_trained,
            "epochs": rep.epochs, "cosine_before": rep.cosine_before, "cosine_after": after,
            "baseline_cosine": rep.baseline_cosine, "gate_floor": floor,
        }),
        verdict: if pass { "pass".into() } else { "hold".into() },
        reason,
        base_score: rep.baseline_cosine,
        output_score: after.unwrap_or(0.0),
        weight_cosine: None,
        metric: "connector-held-out-mean-cosine",
        not_measured: vec![
            "end-to-end-model-quality-with-the-real-encoder".into(),
            "out-of-distribution-behaviour".into(),
            "adversarial-robustness".into(),
        ],
        output_sha256: rep.output_sha256.clone(),
        accepted_below: false,
        dataset_inputs: vec![2],
    }
}

fn drop_probe(_p: crate::native_io::StSource) {}

/// The training gate: held-out loss must fall; a from-scratch model must also
/// beat the majority-class baseline; a fine-tune must not lose accuracy.
fn train_outcome(rep: &crate::train_native::TrainReport, finetune: bool) -> Outcome {
    let loss_ok = rep.val_loss_after < rep.val_loss_before;
    let acc_ok = if finetune {
        rep.val_acc_after + 0.02 >= rep.val_acc_before
    } else {
        rep.val_acc_after > rep.baseline_acc
    };
    let pass = loss_ok && acc_ok;
    let reason = if pass {
        None
    } else {
        Some(format!(
            "the held-out check failed: loss {:.4} -> {:.4}, accuracy {:.4} -> {:.4}, majority baseline {:.4}",
            rep.val_loss_before, rep.val_loss_after, rep.val_acc_before, rep.val_acc_after, rep.baseline_acc
        ))
    };
    Outcome {
        report: serde_json::json!({
            "op": rep.kind, "rows_train": rep.rows_train, "rows_val": rep.rows_val,
            "parameters_trained": rep.parameters_trained, "epochs": rep.epochs,
            "val_loss_before": rep.val_loss_before, "val_loss_after": rep.val_loss_after,
            "val_accuracy_before": rep.val_acc_before, "val_accuracy_after": rep.val_acc_after,
            "baseline_accuracy": rep.baseline_acc,
        }),
        verdict: if pass { "pass".into() } else { "hold".into() },
        reason,
        base_score: if finetune {
            rep.val_acc_before
        } else {
            rep.baseline_acc
        },
        output_score: rep.val_acc_after,
        weight_cosine: None,
        metric: "held-out-accuracy",
        not_measured: vec![
            "out-of-distribution-behaviour".into(),
            "fairness-and-bias".into(),
            "adversarial-robustness".into(),
        ],
        output_sha256: rep.output_sha256.clone(),
        accepted_below: false,
        dataset_inputs: vec![if finetune { 1 } else { 0 }],
    }
}

/// UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` from the system clock.
pub(crate) fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn write_result(folder: &Path, value: &serde_json::Value) {
    if let Ok(bytes) = serde_json::to_vec_pretty(value) {
        let _ = std::fs::write(folder.join("result.json"), bytes);
    }
}

/// Reads `result.json` of a job (route helper). `job_id` must be a
/// well-formed id (`job_` + hex), so it cannot traverse (`CWE-22`).
pub fn read_result(models_dir: &Path, job_id: &str) -> Option<serde_json::Value> {
    let ok = job_id.len() <= 64
        && job_id.starts_with("job_")
        && job_id[4..].chars().all(|c| c.is_ascii_alphanumeric());
    if !ok {
        return None;
    }
    let bytes =
        std::fs::read(production_job_folder(models_dir, job_id).join("result.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Sidecar files a safetensors model needs next to its weights (config and
/// tokenizer). Only these exact names are copied (allow-list, `CWE-22`).
const FUSE_SIDECARS: &[&str] = &[
    "config.json",
    "generation_config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "vocab.json",
    "merges.txt",
    "tokenizer.model",
];
/// Size cap for one copied sidecar (`CWE-400`).
const MAX_SIDECAR_BYTES: u64 = 64 * 1024 * 1024;

/// Hard-links `src` to `dest`, or copies it when linking is not possible
/// (another volume). `dest` must not exist (`create_new`, `CWE-59`).
fn link_or_copy(src: &Path, dest: &Path) -> std::io::Result<&'static str> {
    if std::fs::hard_link(src, dest).is_ok() {
        return Ok("hard-link");
    }
    let mut s = std::fs::File::open(src)?;
    let mut d = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;
    std::io::copy(&mut s, &mut d)?;
    Ok("copy")
}

/// Places a finished fuse output in the models folder so the model list,
/// chat and the convert job can use it, and never overwrites anything.
///
/// * GGUF: `<models>/<output_name>.gguf` (the GGUF carries its own tokenizer).
/// * safetensors: a new folder `<models>/<output_name>/` holding
///   `model.safetensors` plus the allow-listed config and tokenizer sidecars
///   of the first input model, so the folder is a complete model that the
///   convert job can turn into `.nxm`.
///
/// Returns a small JSON status for the result file.
fn publish_to_models(
    models_dir: &Path,
    out_path: &Path,
    first_input: Option<&Path>,
) -> serde_json::Value {
    let fail = |reason: &str| serde_json::json!({ "ok": false, "reason": reason });
    let Some(name) = out_path.file_name().and_then(|n| n.to_str()) else {
        return fail("no file name");
    };
    let is_gguf = name.to_ascii_lowercase().ends_with(".gguf");
    if is_gguf {
        let dest = models_dir.join(name);
        if std::fs::symlink_metadata(&dest).is_ok() {
            return fail("a model with this name already exists in the models folder");
        }
        return match link_or_copy(out_path, &dest) {
            Ok(how) => serde_json::json!({ "ok": true, "name": name, "how": how }),
            Err(_) => {
                let _ = std::fs::remove_file(&dest);
                fail("the fused model could not be placed in the models folder")
            }
        };
    }
    let stem = name.trim_end_matches(".safetensors");
    let folder = models_dir.join(stem);
    // SECURITY: create_dir fails on an existing entry, so nothing is overwritten (CWE-59).
    if std::fs::create_dir(&folder).is_err() {
        return fail("a model with this name already exists in the models folder");
    }
    let result = (|| -> std::io::Result<(&'static str, Vec<&'static str>)> {
        let how = link_or_copy(out_path, &folder.join("model.safetensors"))?;
        let mut copied = Vec::new();
        if let Some(dir) = first_input.and_then(|p| p.parent()) {
            for side in FUSE_SIDECARS {
                let src = dir.join(side);
                // Only regular, non-symlinked, bounded files are copied.
                let Ok(md) = std::fs::symlink_metadata(&src) else {
                    continue;
                };
                if !md.is_file() || md.file_type().is_symlink() || md.len() > MAX_SIDECAR_BYTES {
                    continue;
                }
                let mut s = std::fs::File::open(&src)?;
                let mut d = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(folder.join(side))?;
                std::io::copy(&mut s, &mut d)?;
                copied.push(*side);
            }
        }
        Ok((how, copied))
    })();
    match result {
        Ok((how, copied)) => serde_json::json!({
            "ok": true, "name": format!("{stem}/model.safetensors"), "folder": stem, "how": how, "sidecars": copied,
        }),
        Err(_) => {
            let _ = std::fs::remove_dir_all(&folder);
            fail("the fused model could not be placed in the models folder")
        }
    }
}

/// Runs a native production job to a terminal state.
pub async fn run_native_job(
    state: Arc<RuntimeAppState>,
    id: String,
    spec: ProductionJobSpec,
    job: NativeJob,
) {
    let folder = production_job_folder(&state.models_dir, &id);
    let fail = |state: &Arc<RuntimeAppState>, id: &str, msg: &str| {
        let _ = state.jobs.finish_failed(id, msg);
        crate::jobs::on_job_terminal(state, id, false);
    };
    // Re-validate (defence in depth): work order, files, digests.
    if job.validate_for_submit(&spec.input_digests).is_err() {
        return fail(&state, &id, "native-work-order-refused");
    }
    let files = job.work.input_files();
    let declared = spec.input_digests.clone();
    let files_owned: Vec<(String, &'static str)> =
        files.iter().map(|(p, e)| (p.to_string(), *e)).collect();
    let verify = tokio::task::spawn_blocking(move || -> NResult<Vec<PathBuf>> {
        let mut out = Vec::new();
        for ((p, ext), want) in files_owned.iter().zip(declared.iter()) {
            if *ext == FUSE_MODEL {
                let (path, _) = crate::fuse_native::validate_model_path(p)?;
                // SECURITY: every shard byte is bound to the declared digest (CWE-345).
                if !crate::fuse_native::model_digest(&path)?.eq_ignore_ascii_case(want) {
                    return Err("input-digest-mismatch".into());
                }
                out.push(path);
                continue;
            }
            let cap = if *ext == "jsonl" {
                crate::train_native::MAX_DATASET_BYTES
            } else {
                MAX_CHECKPOINT_BYTES
            };
            let path = validate_input_file(p, ext, cap)?;
            // SECURITY: the real digest must equal the declared one (CWE-345).
            if !sha256_file(&path)?.eq_ignore_ascii_case(want) {
                return Err("input-digest-mismatch".into());
            }
            out.push(path);
        }
        Ok(out)
    })
    .await;
    let inputs: Vec<PathBuf> = match verify {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return fail(&state, &id, &e),
        Err(_) => return fail(&state, &id, "native worker stopped unexpectedly"),
    };
    if state.jobs.is_cancelled(&id) {
        crate::production_job::cleanup_job_folder(&state.models_dir, &id);
        let _ = state.jobs.finish_cancelled(&id);
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }
    state.jobs.progress(&id, 3, Some(4));

    let out_path = folder.join(format!("{}.{}", spec.output_name, job.work.output_ext()));
    let started = Instant::now();
    let wall = spec.caps.wall_secs;
    let stop_state = Arc::clone(&state);
    let stop_id = id.clone();
    let models_dir = state.models_dir.clone();
    let job_c = job.clone();
    let caps = spec.caps.clone();
    let out_c = out_path.clone();
    let id_c = id.clone();
    // DRV-15: merge and growth outputs get the drive write safeguards switched on in the Safeguards page (never
    // from the work order: CWE-20). The guard always runs so the result records write speeds.
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let write_guard = match nexus_ollama::write_guard::WriteGuard::new(write_cfg) {
        Ok(g) => Arc::new(g),
        Err(_) => return fail(&state, &id, "drive-safeguard-settings-refused"),
    };
    let write_guard_c = Arc::clone(&write_guard);
    let growth_limits = state.growth_limits.read().await.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _write_scope = nexus_ollama::write_guard::enter_scope(write_guard_c);
        let stop = move || -> Option<&'static str> {
            if stop_state.jobs.is_cancelled(&stop_id) {
                Some("cancelled")
            } else if started.elapsed().as_secs() > wall {
                Some("wall-time-cap-exceeded")
            } else {
                None
            }
        };
        // SECURITY: the growth limits bind merges on every route, because each one ends here (CWE-770, NIST SC-5).
        // The route may already have asked; this check uses the files whose digests were just confirmed.
        if let Some(size) = job_c.work.planned_model_size()? {
            check_merge_limits(size, &growth_limits, &models_dir)?;
        }
        execute(&job_c, &inputs, &out_c, &models_dir, &id_c, &caps, &stop)
    })
    .await;

    if state.jobs.is_cancelled(&id) {
        crate::production_job::cleanup_job_folder(&state.models_dir, &id);
        let _ = state.jobs.finish_cancelled(&id);
        crate::jobs::on_job_terminal(&state, &id, false);
        return;
    }
    let outcome = match result {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let _ = std::fs::remove_file(&out_path);
            return fail(&state, &id, &e);
        }
        Err(_) => {
            let _ = std::fs::remove_file(&out_path);
            return fail(&state, &id, "native worker stopped unexpectedly");
        }
    };

    let mut result_json = serde_json::json!({
        "job_id": id,
        "op": job.work.op(),
        "report": outcome.report,
        "gate": { "verdict": outcome.verdict, "reason": outcome.reason },
        "not_measured": outcome.not_measured,
        "measured_at": utc_now(),
        "storage_write": write_guard.report(),
    });
    if outcome.verdict != "pass" {
        // SECURITY: a held output is never committed (UNX-QA-10, CWE-345).
        let _ = std::fs::remove_file(&out_path);
        write_result(&folder, &result_json);
        let msg = outcome.reason.clone().unwrap_or_else(|| {
            "the quality gate held the output; nothing was committed".to_string()
        });
        return fail(&state, &id, &msg);
    }

    // Build the production record from MEASURED numbers.
    let output_bytes = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
    let report_digest = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&result_json["report"]).unwrap_or_default())
        )
    };
    // D31 licence inheritance: a licence the caller declared wins; otherwise
    // the input file (and its folder's model card / LICENSE) is detected with
    // the bounded `nexus_detect` readers. Anything unresolved, conflicting or
    // multi-licence stays `NOASSERTION` (fail closed, CWE-20/CWE-863), so the
    // produced record never claims a licence its parents do not show.
    let input_files = job.work.input_files();
    let lic = |i: usize| {
        job.parent_licenses.get(i).cloned().unwrap_or_else(|| {
            input_files
                .get(i)
                .map(|(p, _)| {
                    nexus_detect::licence_detect::detect_model_licence(
                        nexus_detect::record::Vocabulary::builtin(),
                        std::path::Path::new(p),
                        &nexus_detect::acquire::Limits::default(),
                    )
                })
                .filter(|d| d.id != "unknown")
                .map(|d| d.spdx)
                .unwrap_or_else(|| "NOASSERTION".to_string())
        })
    };
    let mut parents = Vec::new();
    let mut datasets = Vec::new();
    for (i, d) in spec.input_digests.iter().enumerate() {
        if outcome.dataset_inputs.contains(&i) {
            datasets.push((
                ProductionDatasetRef {
                    sha256: d.clone(),
                    role: "training-set".to_string(),
                    spdx_license: lic(i),
                    private_data: false,
                },
                vec![],
            ));
        } else {
            let relation = match &job.work {
                NativeWork::Merge { .. }
                | NativeWork::Fuse { .. }
                | NativeWork::LoraMerge { .. } => "merge",
                NativeWork::Quantize { .. } => "quantized",
                NativeWork::FineTune { .. }
                | NativeWork::LoraTrain { .. }
                | NativeWork::Aggregate { .. } => "adapter",
                NativeWork::Grow { .. } => "grow",
                NativeWork::Connector { .. } => {
                    if i == 0 {
                        "extracted"
                    } else {
                        "adapter"
                    }
                }
                NativeWork::Train { .. } => "finetune",
            };
            parents.push((
                ProductionParentRef {
                    sha256: d.clone(),
                    relation: relation.to_string(),
                    spdx_license: lic(i),
                },
                vec![],
            ));
        }
    }
    // A from-scratch train has no parent model; the dataset is its only input.
    // The record requires at least one parent, so a from-scratch model names
    // the dataset digest as its (data) parent with relation `finetune`.
    if parents.is_empty() {
        if let Some(d) = spec.input_digests.first() {
            parents.push((
                ProductionParentRef {
                    sha256: d.clone(),
                    relation: "finetune".to_string(),
                    spdx_license: lic(0),
                },
                vec![],
            ));
        }
    }
    let job_kind = match &job.work {
        NativeWork::Merge { method, .. } => format!("merge:{method}"),
        NativeWork::Fuse { method, .. } => format!("merge:{method}"),
        NativeWork::LoraMerge { .. } => "merge:lora".to_string(),
        NativeWork::Quantize { policy, .. } => format!("quantise:{policy}"),
        NativeWork::Train { .. } => "train".to_string(),
        NativeWork::FineTune { .. } => "fine-tune".to_string(),
        NativeWork::LoraTrain { .. } => "lora-train".to_string(),
        NativeWork::Grow { plan, .. } => format!("grow:{}", plan.method.as_str()),
        NativeWork::Aggregate { method, .. } => format!("aggregate:{method}"),
        NativeWork::Connector { connector_kind, .. } => format!("connector:{connector_kind}"),
    };
    let summary = EvaluationSummary {
        suite_id: "native-measured-v1".to_string(),
        primary_metric: outcome.metric.to_string(),
        base_score: outcome.base_score,
        output_score: outcome.output_score,
        weight_cosine_diagnostic: outcome.weight_cosine,
        passed_threshold: !outcome.accepted_below,
        user_accepted_below_threshold: if outcome.accepted_below {
            Some(true)
        } else {
            None
        },
        not_measured: outcome.not_measured.clone(),
    };
    let record = build_validated_production_record(
        outcome.output_sha256.clone(),
        4,
        &job_kind,
        "text",
        // SECURITY (UNX-SEC-18 / UNX-ETH-02): a job that named consents is a
        // voice or likeness job, so the record must carry them.
        !job.consent_record_ids.is_empty(),
        native_tool(),
        spec.recipe_blob_sha256.clone(),
        parents,
        datasets,
        job.consent_record_ids.clone(),
        report_digest,
        summary,
        utc_now(),
    );
    match record {
        Ok(rec) => {
            result_json["output"] = serde_json::json!({
                "name": out_path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                "sha256": outcome.output_sha256,
                "bytes": output_bytes,
            });
            result_json["production_record"] = serde_json::to_value(&rec).unwrap_or_default();
            // Mock audit MA-06: the record of a real job is listed by
            // `GET /v1/nexus/production/records`, so the Workshop's Provenance
            // tab shows real lineage instead of a hand-made one.
            state.production_records.write().await.push(rec.clone());
            if let NativeWork::Fuse {
                publish: true,
                input_paths,
                ..
            } = &job.work
            {
                let first = input_paths.first().map(PathBuf::from);
                result_json["published"] =
                    publish_to_models(&state.models_dir, &out_path, first.as_deref());
            }
            if let NativeWork::Grow { publish: true, .. } = &job.work {
                result_json["published"] = publish_to_models(&state.models_dir, &out_path, None);
            }
            write_result(&folder, &result_json);
            state.jobs.progress(&id, 4, Some(4));
            let _ = state.jobs.finish_completed(&id, 4, 4);
            crate::jobs::on_job_terminal(&state, &id, true);
        }
        Err(e) => {
            let _ = std::fs::remove_file(&out_path);
            write_result(&folder, &result_json);
            // The builder's refusal text is fixed repo text (no caller input).
            let _ = e;
            fail(&state, &id, "the production record was refused");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merge(method: &str, n: usize) -> NativeWork {
        NativeWork::Merge {
            method: method.into(),
            input_paths: (0..n).map(|i| format!("/tmp/m{i}.safetensors")).collect(),
            t: 0.5,
            density: 0.5,
            drop: 0.3,
            seed: 0,
            min_mean_cosine: None,
        }
    }

    #[test]
    fn growth_limits_bind_merges_and_nothing_else_here() {
        use crate::growth_limits::GrowthLimits;
        let dir = std::env::temp_dir();
        let capped = |parameters, bytes| {
            Ok(GrowthLimits {
                max_parameters: parameters,
                max_storage_bytes: bytes,
                min_free_disk_bytes: 0,
            })
        };
        assert!(check_merge_limits((10, 40), &capped(Some(10), Some(40)), &dir).is_ok());
        assert!(check_merge_limits((11, 40), &capped(Some(10), None), &dir).is_err());
        assert!(check_merge_limits((10, 41), &capped(None, Some(40)), &dir).is_err());
        // A broken policy refuses; it never means "no limits".
        let e = check_merge_limits((1, 1), &Err("broken".into()), &dir).unwrap_err();
        assert!(e.starts_with("merge refused"), "{e}");
        // A missing input is an error, not a size of zero.
        assert!(merge("linear", 2).planned_model_size().is_err());
    }

    #[test]
    fn merge_input_counts_follow_the_method() {
        assert!(merge("linear", 2).validate().is_ok());
        assert_eq!(
            merge("linear", 3).validate(),
            Err("merge-input-count-mismatch")
        );
        assert!(merge("ties", 3).validate().is_ok());
        assert_eq!(
            merge("dare", 2).validate(),
            Err("merge-input-count-mismatch")
        );
        assert_eq!(merge("evil", 2).validate(), Err("unknown-merge-method"));
    }

    #[test]
    fn utc_timestamp_is_well_formed() {
        let s = utc_now();
        assert_eq!(s.len(), 20);
        assert!(s.starts_with("20") && s.ends_with('Z'));
    }

    #[test]
    fn result_ids_cannot_traverse() {
        let dir = std::env::temp_dir();
        assert!(read_result(&dir, "../etc/passwd").is_none());
        assert!(read_result(&dir, "job_../x").is_none());
    }
}
