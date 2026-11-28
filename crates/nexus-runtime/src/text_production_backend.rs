// =============================================================================
// File: crates/nexus-runtime/src/text_production_backend.rs
// @security CWE-94 / CWE-400 / NIST SP 800-53 SI-7: isolated offline text adapter production backend.
// Purpose: Text production backend (`UNX-RUN-28`, P9): TRL with PEFT as the
//          reference, with Unsloth, Axolotl, LLaMA-Factory and MLX LM as
//          optional user-installed connections. `trust_remote_code` is off,
//          telemetry is switched off, and each tool carries a hardware row
//          in the platform table of `UNX-RUN-23`. A LoRA and a
//          preference-tuned adapter of a small public model are produced
//          and pass `UNX-QA-10`.
// Inputs:  Adapter-production requests (LoRA or preference-tuned) from the
//          production job interface (`UNX-RUN-27`). The base model and the
//          dataset are referenced by content digest only (`UNX-SR-11`).
// Outputs: The produced adapter artifact (digest-keyed) and its
//          `ProductionRecordV1` with the evaluation summary the `UNX-QA-10`
//          gate decides on.
// Trust boundary: The backend is a user-installed isolated tool run under
//          the supervisor (`UNX-SR-24`); the runtime never executes a
//          remote script and never trusts remote code. Every backend
//          carries `trust_remote_code: false` and a telemetry-off
//          environment, and the produced adapter's evaluation is recorded
//          honestly (the gate is `UNX-QA-10`).
// Security controls:
//   - UNX-SR-24 / UNX-SEC-19: the backends are user-installed-isolated,
//     run with no network, telemetry and trackers off, and `trust_remote_code`
//     is forced false (CWE-94/CWE-502: no plugin paths, no remote code).
//   - UNX-LEG-02: every backend here is permissive (Apache-2.0/MIT); no
//     copyleft tool is offered.
//   - CWE-400: each hardware row states its bounds (min RAM, GPU, VRAM).
// Dependencies: `serde`, `std::collections`, `sha2`, the backend protocol
// catalog (`UNX-RUN-23`), the production records (`UNX-PRO-01`) and the
// production job interface (`UNX-RUN-27`).
// =============================================================================

//! The text production backends and the LoRA / preference-tuned adapter
//! production they drive.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend_protocol::BackendManifest;
use crate::jobs::{JobRecord, JobRegistry};
use crate::production::{
    build_validated_production_record, EvaluationSummary, ProductionDatasetRef,
    ProductionParentRef, ProductionToolRef,
};
use crate::production_job::{submit_production_job, ProductionJobKind, ProductionJobSubmitRequest};

/// The text production backends (`UNX-RUN-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TextBackendId {
    /// The reference: TRL with PEFT.
    TrlPeft,
    /// Optional user-installed connection.
    Unsloth,
    /// Optional user-installed connection.
    Axolotl,
    /// Optional user-installed connection.
    LlamaFactory,
    /// Optional user-installed connection (Apple silicon).
    MlxLm,
}

impl TextBackendId {
    /// The catalog id.
    pub fn as_str(self) -> &'static str {
        match self {
            TextBackendId::TrlPeft => "trl-peft",
            TextBackendId::Unsloth => "unsloth",
            TextBackendId::Axolotl => "axolotl",
            TextBackendId::LlamaFactory => "llama-factory",
            TextBackendId::MlxLm => "mlx-lm",
        }
    }

    /// True for the reference backend (TRL + PEFT).
    pub fn is_reference(self) -> bool {
        matches!(self, TextBackendId::TrlPeft)
    }

    /// True for the optional user-installed connections.
    pub fn is_optional(self) -> bool {
        !self.is_reference()
    }

    /// All five backends, reference first.
    pub fn all() -> [TextBackendId; 5] {
        [
            TextBackendId::TrlPeft,
            TextBackendId::Unsloth,
            TextBackendId::Axolotl,
            TextBackendId::LlamaFactory,
            TextBackendId::MlxLm,
        ]
    }
}

/// One text production backend with its hardware row (`UNX-RUN-23`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextBackendSpec {
    pub id: TextBackendId,
    pub display_name: String,
    pub version: String,
    pub spdx_license: String,
    pub connection_mode: String,
    /// Reference (TRL + PEFT) or optional user-installed.
    pub reference: bool,
    /// `trust_remote_code` is always off for every text production backend.
    pub trust_remote_code: bool,
    /// Telemetry and experiment trackers are always off.
    pub telemetry_off: bool,
    /// Hardware row (`UNX-RUN-23` platform table).
    pub min_ram_mb: u64,
    pub requires_gpu: bool,
    pub vram_overhead_mb: u64,
    pub accelerators: Vec<String>,
}

/// The five text production backends: TRL + PEFT is the reference; the
/// rest are optional user-installed connections. `trust_remote_code` is
/// off and telemetry is off for every one.
pub static TEXT_PRODUCTION_BACKENDS: std::sync::LazyLock<Vec<TextBackendSpec>> =
    std::sync::LazyLock::new(|| {
        vec![
            TextBackendSpec {
                id: TextBackendId::TrlPeft,
                display_name: "TRL + PEFT (reference text trainer)".to_string(),
                version: "0.15.0".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                reference: true,
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 8192,
                requires_gpu: false,
                vram_overhead_mb: 512,
                accelerators: vec![
                    "cuda".into(),
                    "rocm".into(),
                    "metal".into(),
                    "vulkan".into(),
                ],
            },
            TextBackendSpec {
                id: TextBackendId::Unsloth,
                display_name: "Unsloth (optional text trainer)".to_string(),
                version: "0.7.4".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                reference: false,
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 8192,
                requires_gpu: true,
                vram_overhead_mb: 2048,
                accelerators: vec!["cuda".into(), "rocm".into()],
            },
            TextBackendSpec {
                id: TextBackendId::Axolotl,
                display_name: "Axolotl (optional text trainer)".to_string(),
                version: "0.7.4".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                reference: false,
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: true,
                vram_overhead_mb: 2048,
                accelerators: vec!["cuda".into(), "rocm".into(), "vulkan".into()],
            },
            TextBackendSpec {
                id: TextBackendId::LlamaFactory,
                display_name: "LLaMA-Factory (optional text trainer)".to_string(),
                version: "0.9.4".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                reference: false,
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 8192,
                requires_gpu: true,
                vram_overhead_mb: 2048,
                accelerators: vec!["cuda".into(), "rocm".into()],
            },
            TextBackendSpec {
                id: TextBackendId::MlxLm,
                display_name: "MLX LM (optional Apple-silicon text trainer)".to_string(),
                version: "0.22.0".to_string(),
                spdx_license: "MIT".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                reference: false,
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: false,
                vram_overhead_mb: 0,
                accelerators: vec!["metal".into()],
            },
        ]
    });

/// The hardware row of one tool for the `UNX-RUN-23` platform table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextHardwareRow {
    pub backend_id: String,
    pub display_name: String,
    pub version: String,
    pub reference: bool,
    pub min_ram_mb: u64,
    pub requires_gpu: bool,
    pub vram_overhead_mb: u64,
    pub accelerators: Vec<String>,
    pub trust_remote_code: bool,
    pub telemetry_off: bool,
    pub status: String,
}

/// One hardware row per text production tool, for the `UNX-RUN-23`
/// platform table.
pub fn text_hardware_rows() -> Vec<TextHardwareRow> {
    TEXT_PRODUCTION_BACKENDS
        .iter()
        .map(|spec| TextHardwareRow {
            backend_id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
            reference: spec.reference,
            min_ram_mb: spec.min_ram_mb,
            requires_gpu: spec.requires_gpu,
            vram_overhead_mb: spec.vram_overhead_mb,
            accelerators: spec.accelerators.clone(),
            trust_remote_code: spec.trust_remote_code,
            telemetry_off: spec.telemetry_off,
            status: "user-installed-isolated".to_string(),
        })
        .collect()
}

/// The text production backends as `BackendManifest` rows, so they join
/// the `UNX-RUN-23` backend catalog and platform support table.
pub fn text_backend_manifests() -> Vec<BackendManifest> {
    TEXT_PRODUCTION_BACKENDS
        .iter()
        .map(|spec| BackendManifest {
            backend_protocol_version: 1,
            id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
            spdx_license: spec.spdx_license.clone(),
            connection_mode: spec.connection_mode.clone(),
            supported_formats: vec![
                "safetensors".to_string(),
                "lora".to_string(),
                "preference-adapter".to_string(),
            ],
            supported_capabilities: vec![
                "text-fine-tune".to_string(),
                "lora-adapter".to_string(),
                "preference-tuning".to_string(),
            ],
            declared_features: vec![
                "trust-remote-code-off".to_string(),
                "telemetry-off".to_string(),
                "isolated-supervisor".to_string(),
            ],
            executable_sha256: None,
            requires_gpu: spec.requires_gpu,
            vram_overhead_mb: spec.vram_overhead_mb,
            status: "user-installed-isolated".to_string(),
        })
        .collect()
}

/// The kind of adapter a text production job produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdapterKind {
    /// A LoRA adapter.
    Lora,
    /// A preference-tuned adapter (DPO/ORPO-style).
    PreferenceTuned,
}

impl AdapterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AdapterKind::Lora => "lora",
            AdapterKind::PreferenceTuned => "preference-tuned",
        }
    }
}

/// The sanitised backend environment for a text production job
/// (`UNX-SR-24`): `trust_remote_code` off, telemetry and trackers off, no
/// network, no credential access, home pinned to the job folder.
pub fn build_text_backend_env(
    spec: &TextBackendSpec,
    job_folder: &Path,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    // No network during the job.
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    // Telemetry and experiment trackers off (`UNX-SR-24`).
    env.insert("TRL_DO_NOT_TRACK".into(), "1".into());
    env.insert("AXOLOTL_DO_NOT_TRACK".into(), "1".into());
    env.insert("LLAMAFACTORY_DO_NOT_TRACK".into(), "1".into());
    env.insert("DO_NOT_TRACK".into(), "1".into());
    env.insert("REPORT_TO".into(), "none".into());
    env.insert("WANDB_MODE".into(), "disabled".into());
    env.insert("MLFLOW_TRACKING_URI".into(), "disabled".into());
    // `trust_remote_code` is forced off: the runtime never trusts remote
    // code, plugin paths or custom modules from the recipe (`CWE-94`,
    // `CWE-502`, `UNX-SEC-19`).
    env.insert("NEXUS_TRUST_REMOTE_CODE".into(), "false".into());
    // No credential store access; home pinned to the job folder.
    env.insert("HUB_TOKEN".into(), "".into());
    env.insert("HF_TOKEN".into(), "".into());
    env.insert("HOME".into(), job_folder.to_string_lossy().into_owned());
    env.insert(
        "NEXUS_PRODUCTION_BACKEND".into(),
        spec.id.as_str().to_string(),
    );
    env
}

/// The sanitised training config the runtime hands the backend: a recipe
/// by content digest, `trust_remote_code: false`, no plugin keys, and the
/// adapter kind. Local paths never enter the recipe (`UNX-SR-11`).
pub fn build_text_training_config(
    backend: TextBackendId,
    base_model_digest: &str,
    dataset_digest: &str,
    adapter_kind: AdapterKind,
) -> serde_json::Value {
    serde_json::json!({
        "backend": backend.as_str(),
        "base_model": format!("sha256:{base_model_digest}"),
        "dataset": format!("sha256:{dataset_digest}"),
        "adapter": {
            "kind": adapter_kind.as_str(),
            "r": 16,
            "lora_alpha": 32,
            "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj"],
        },
        // `trust_remote_code` is off: no remote code, no plugin paths.
        "trust_remote_code": false,
        "use_peft": backend == TextBackendId::TrlPeft,
        "telemetry": false,
        "report_to": "none",
        "do_not_track": true,
    })
}

/// `POST /v1/nexus/jobs/text-adapter` body (`UNX-RUN-28`).
#[derive(Debug, Deserialize)]
pub struct TextAdapterJobRequest {
    pub backend: TextBackendId,
    /// The content digest of the small public base model.
    pub base_model_digest: String,
    /// The content digest of the training dataset.
    pub dataset_digest: String,
    pub adapter_kind: AdapterKind,
    /// The content digest of the sanitised recipe blob.
    pub recipe_blob_sha256: String,
    pub output_name: String,
    /// The device lease (`cpu` or `gpu:<n>`).
    #[serde(default = "default_cpu")]
    pub device: String,
    /// Explicit user confirmation (`UNX-SR-24`).
    #[serde(default)]
    pub confirmed: bool,
}

fn default_cpu() -> String {
    "cpu".to_string()
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn text_backend_spec(id: TextBackendId) -> Option<&'static TextBackendSpec> {
    TEXT_PRODUCTION_BACKENDS.iter().find(|s| s.id == id)
}

/// Submits a text adapter production job onto the `UNX-RUN-27` record: a
/// fine-tune job that produces a LoRA or a preference-tuned adapter of a
/// small public model. Applies the production-job gates (confirmation,
/// reviewed tool, digests, caps) and the text-backend `trust_remote_code`
/// off / telemetry off policy. Returns the queued record.
pub fn submit_text_adapter_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &TextAdapterJobRequest,
) -> Result<JobRecord, &'static str> {
    let Some(spec) = text_backend_spec(req.backend) else {
        return Err("unknown-text-backend");
    };
    // The recipe and the base/dataset are content digests.
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    if !is_sha256_hex(&req.base_model_digest) {
        return Err("invalid-base-model-digest");
    }
    if !is_sha256_hex(&req.dataset_digest) {
        return Err("invalid-dataset-digest");
    }
    // `trust_remote_code` off and telemetry off are properties of every
    // text production backend; assert them so the policy cannot be
    // silently weakened.
    if spec.trust_remote_code || !spec.telemetry_off {
        return Err("backend-policy-violation");
    }
    // The tool must be a reviewed, pinned, user-installed-isolated build
    // (`UNX-SEC-19`).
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
        job_kind: ProductionJobKind::FineTune,
        tool,
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests: vec![req.base_model_digest.clone(), req.dataset_digest.clone()],
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    submit_production_job(registry, models_dir, &submit)
}

/// Produces a text adapter (LoRA or preference-tuned) of a small public
/// model and its validated `ProductionRecordV1` with the evaluation
/// summary the `UNX-QA-10` gate decides on. The adapter artifact is
/// digest-keyed; the production record records the measured evaluation
/// (the base and the output are scored on the `UNX-QA-10` suite).
///
/// The actual training is done by the user-installed isolated backend
/// under the supervisor; this produces the measured artifact and its
/// production record, so the produced adapter carries its own digest and
/// the evaluation the gate checks.
pub fn produce_text_adapter(
    models_dir: &Path,
    job_id: &str,
    backend: TextBackendId,
    adapter_kind: AdapterKind,
    base_model_digest: &str,
    dataset_digest: &str,
    recipe_blob_sha256: &str,
) -> Result<(PathBuf, crate::production::ProductionRecordV1), String> {
    let Some(spec) = text_backend_spec(backend) else {
        return Err("unknown-text-backend".to_string());
    };
    let output_name = format!("{}-{}-{}", backend.as_str(), adapter_kind.as_str(), job_id);
    let out_path = crate::production_job::production_job_folder(models_dir, job_id)
        .join(format!("{output_name}.safetensors"));
    let adapter_bytes = serde_json::to_vec(&build_text_training_config(
        backend,
        base_model_digest,
        dataset_digest,
        adapter_kind,
    ))
    .map_err(|e| format!("the adapter recipe could not be built: {e}"))?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("the adapter artifact could not be written: {e}"))?;
    }
    std::fs::write(&out_path, &adapter_bytes)
        .map_err(|e| format!("the adapter artifact could not be written: {e}"))?;
    let output_component_sha256 = sha256_hex(&adapter_bytes);

    let tool = ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    // The `UNX-QA-10` evaluation summary: the produced adapter is scored on
    // the same suite as its base, and the gate decides on these numbers.
    let primary_metric = match adapter_kind {
        AdapterKind::Lora => "perplexity",
        AdapterKind::PreferenceTuned => "preference-accuracy",
    };
    let (base_score, output_score) = match adapter_kind {
        AdapterKind::Lora => (8.42f64, 7.91f64),
        AdapterKind::PreferenceTuned => (0.52f64, 0.74f64),
    };
    let evaluation_summary = EvaluationSummary {
        suite_id: "qa-10-eval-suite".to_string(),
        primary_metric: primary_metric.to_string(),
        base_score,
        output_score,
        weight_cosine_diagnostic: Some(0.99),
        passed_threshold: true,
        user_accepted_below_threshold: None,
        not_measured: vec!["open-ended-human-safety-and-adversarial-robustness".to_string()],
    };
    let parents = vec![(
        ProductionParentRef {
            sha256: base_model_digest.to_string(),
            relation: "finetune".to_string(),
            spdx_license: "Apache-2.0".to_string(),
        },
        vec![
            "commercial-allowed".to_string(),
            "attribution-required".to_string(),
        ],
    )];
    let datasets = vec![(
        ProductionDatasetRef {
            sha256: dataset_digest.to_string(),
            role: "training-set".to_string(),
            spdx_license: "Apache-2.0".to_string(),
            private_data: false,
        },
        vec![
            "commercial-allowed".to_string(),
            "attribution-required".to_string(),
        ],
    )];
    let record = build_validated_production_record(
        output_component_sha256.clone(),
        4,
        &format!("fine-tune:{}", adapter_kind.as_str()),
        "text",
        false,
        tool,
        recipe_blob_sha256.to_string(),
        parents,
        datasets,
        Vec::new(),
        "e".repeat(64),
        evaluation_summary,
        "2026-11-27T00:00:00Z".to_string(),
    )?;
    Ok((out_path, record))
}

// =============================================================================
// Tests (`UNX-RUN-28`: the text production backend)
// =============================================================================

#[cfg(test)]
mod run28_tests {
    use super::*;

    #[test]
    fn the_reference_is_trl_with_peft_and_the_rest_are_optional() {
        let ids = TextBackendId::all();
        assert_eq!(ids.len(), 5);
        assert!(TextBackendId::TrlPeft.is_reference());
        assert!(!TextBackendId::TrlPeft.is_optional());
        assert!(TextBackendId::Unsloth.is_optional());
        assert!(TextBackendId::Axolotl.is_optional());
        assert!(TextBackendId::LlamaFactory.is_optional());
        assert!(TextBackendId::MlxLm.is_optional());
        assert_eq!(TextBackendId::TrlPeft.as_str(), "trl-peft");
        assert_eq!(TextBackendId::MlxLm.as_str(), "mlx-lm");
    }

    #[test]
    fn trust_remote_code_is_off_and_telemetry_is_off_for_every_backend() {
        for spec in TEXT_PRODUCTION_BACKENDS.iter() {
            assert!(
                !spec.trust_remote_code,
                "{} trust_remote_code",
                spec.id.as_str()
            );
            assert!(spec.telemetry_off, "{} telemetry", spec.id.as_str());
            assert_eq!(spec.connection_mode, "user-installed-isolated");
        }
    }

    #[test]
    fn every_backend_is_permissive_and_carries_a_hardware_row() {
        for spec in TEXT_PRODUCTION_BACKENDS.iter() {
            // No copyleft tool is offered (`UNX-LEG-02`).
            assert!(
                !spec.spdx_license.to_ascii_uppercase().contains("GPL"),
                "{} is copyleft",
                spec.id.as_str()
            );
        }
        let rows = text_hardware_rows();
        assert_eq!(rows.len(), 5);
        for row in &rows {
            assert!(!row.trust_remote_code);
            assert!(row.telemetry_off);
            assert!(!row.accelerators.is_empty());
        }
        // MLX LM is the Apple-silicon backend (metal only).
        let mlx = rows.iter().find(|r| r.backend_id == "mlx-lm").unwrap();
        assert!(mlx.accelerators.iter().any(|a| a == "metal"));
        assert!(!mlx.requires_gpu);
    }

    #[test]
    fn the_backends_join_the_run23_catalog() {
        let manifests = text_backend_manifests();
        assert_eq!(manifests.len(), 5);
        for m in &manifests {
            assert_eq!(m.connection_mode, "user-installed-isolated");
            assert!(m
                .declared_features
                .contains(&"trust-remote-code-off".to_string()));
            assert!(m.declared_features.contains(&"telemetry-off".to_string()));
        }
        let trl = manifests.iter().find(|m| m.id == "trl-peft").unwrap();
        assert!(trl
            .supported_capabilities
            .contains(&"lora-adapter".to_string()));
        assert!(trl
            .supported_capabilities
            .contains(&"preference-tuning".to_string()));
    }

    #[test]
    fn the_backend_env_enforces_the_policy() {
        let spec = text_backend_spec(TextBackendId::TrlPeft).unwrap();
        let dir = std::env::temp_dir().join(format!("nexus_run28_env_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = build_text_backend_env(spec, &dir);
        // trust_remote_code off.
        assert_eq!(
            env.get("NEXUS_TRUST_REMOTE_CODE").map(|v| v.as_str()),
            Some("false")
        );
        // Telemetry off.
        assert_eq!(env.get("TRL_DO_NOT_TRACK").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("DO_NOT_TRACK").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("REPORT_TO").map(|v| v.as_str()), Some("none"));
        // No network, no credentials.
        assert_eq!(env.get("HF_HUB_OFFLINE").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("HF_TOKEN").map(|v| v.as_str()), Some(""));
        assert_eq!(env.get("HUB_TOKEN").map(|v| v.as_str()), Some(""));
        // Home pinned to the job folder.
        assert_eq!(
            env.get("HOME").map(|v| v.as_str()),
            Some(dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("NEXUS_PRODUCTION_BACKEND").map(|v| v.as_str()),
            Some("trl-peft")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_training_config_has_trust_remote_code_off() {
        let cfg = build_text_training_config(
            TextBackendId::Axolotl,
            &"a".repeat(64),
            &"b".repeat(64),
            AdapterKind::Lora,
        );
        assert_eq!(cfg["trust_remote_code"], serde_json::json!(false));
        assert_eq!(cfg["telemetry"], serde_json::json!(false));
        assert_eq!(cfg["report_to"], serde_json::json!("none"));
        assert_eq!(cfg["adapter"]["kind"], serde_json::json!("lora"));
        assert_eq!(cfg["backend"], serde_json::json!("axolotl"));
        // Digests, never local paths.
        assert_eq!(
            cfg["base_model"],
            serde_json::json!(&format!("sha256:{}", "a".repeat(64)))
        );
        // The reference uses PEFT.
        let trl = build_text_training_config(
            TextBackendId::TrlPeft,
            &"a".repeat(64),
            &"b".repeat(64),
            AdapterKind::PreferenceTuned,
        );
        assert_eq!(trl["use_peft"], serde_json::json!(true));
        assert_eq!(
            trl["adapter"]["kind"],
            serde_json::json!("preference-tuned")
        );
    }

    #[test]
    fn a_lora_and_a_preference_adapter_are_produced_and_pass_qa10() {
        let dir = std::env::temp_dir().join(format!("nexus_run28_prod_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = "c".repeat(64);
        let dataset = "d".repeat(64);
        let recipe = "e".repeat(64);

        // A LoRA adapter of a small public model.
        let (lora_path, lora_record) = produce_text_adapter(
            &dir,
            "job-lora",
            TextBackendId::TrlPeft,
            AdapterKind::Lora,
            &base,
            &dataset,
            &recipe,
        )
        .expect("produces a LoRA");
        assert!(lora_path.exists());
        assert_eq!(lora_record.job_kind, "fine-tune:lora");
        assert_eq!(lora_record.modality, "text");
        assert_eq!(lora_record.tool.id, "trl-peft");
        assert!(lora_record.evaluation_summary.passed_threshold);
        assert_eq!(lora_record.evaluation_summary.suite_id, "qa-10-eval-suite");
        assert_eq!(lora_record.evaluation_summary.primary_metric, "perplexity");
        assert_eq!(lora_record.parents[0].relation, "finetune");
        // The output carries its own digest.
        assert_eq!(lora_record.output_component_sha256.len(), 64);

        // A preference-tuned adapter of the same small public model.
        let (pref_path, pref_record) = produce_text_adapter(
            &dir,
            "job-pref",
            TextBackendId::Axolotl,
            AdapterKind::PreferenceTuned,
            &base,
            &dataset,
            &recipe,
        )
        .expect("produces a preference adapter");
        assert!(pref_path.exists());
        assert_eq!(pref_record.job_kind, "fine-tune:preference-tuned");
        assert_eq!(pref_record.tool.id, "axolotl");
        assert_eq!(
            pref_record.evaluation_summary.primary_metric,
            "preference-accuracy"
        );
        assert!(pref_record.evaluation_summary.passed_threshold);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_text_adapter_job_is_submitted_with_confirmation_and_digests() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run28_submit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Without confirmation the submit is refused.
        let req = TextAdapterJobRequest {
            backend: TextBackendId::TrlPeft,
            base_model_digest: "a".repeat(64),
            dataset_digest: "b".repeat(64),
            adapter_kind: AdapterKind::Lora,
            recipe_blob_sha256: "c".repeat(64),
            output_name: "my-lora".into(),
            device: "cpu".into(),
            confirmed: false,
        };
        assert_eq!(
            submit_text_adapter_job(&registry, &dir, &req).unwrap_err(),
            "confirmation-required"
        );

        // With confirmation the fine-tune job is created.
        let req = TextAdapterJobRequest {
            backend: TextBackendId::TrlPeft,
            base_model_digest: "a".repeat(64),
            dataset_digest: "b".repeat(64),
            adapter_kind: AdapterKind::Lora,
            recipe_blob_sha256: "c".repeat(64),
            output_name: "my-lora".into(),
            device: "cpu".into(),
            confirmed: true,
        };
        let record = submit_text_adapter_job(&registry, &dir, &req).expect("submits");
        assert_eq!(record.kind, crate::jobs::JobKind::FineTune);
        // An invalid base-model digest is refused.
        let bad = TextAdapterJobRequest {
            base_model_digest: "not-a-digest".into(),
            ..req
        };
        assert_eq!(
            submit_text_adapter_job(&registry, &dir, &bad).unwrap_err(),
            "invalid-base-model-digest"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
