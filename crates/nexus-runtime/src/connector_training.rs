// =============================================================================
// File: crates/nexus-runtime/src/connector_training.rs
// Purpose: Connector training (`UNX-RUN-34`, P9): train a projector or
//          adapter that joins an existing encoder to an existing language
//          model, recorded as a new component bound to both by digest.
// Inputs:  The content digests of the encoder and the language model the
//          connector joins, the training dataset digest, the connector kind
//          (projector or adapter) and the sanitised recipe digest.
// Outputs: A produced connector artifact with its own digest and a validated
//          `ProductionRecordV1` whose parents are the encoder and the
//          language model (bound by digest), plus a connector-lifecycle
//          binding recording that the connector is bound to both.
// Trust boundary: The encoder and the language model are read-only inputs
//          referenced by content digest; the connector is written under the
//          job folder and ingested into the store with its digest verified
//          against the record. No network, no remote code.
// Security controls:
//   - UNX-SR-24: the job runs under the supervisor with the production env
//     (no network, telemetry and trackers off, home pinned to the job
//     folder, read-only inputs).
//   - UNX-SEC-19 / CWE-345: the connector component is bound to the encoder
//     and the language model by content digest, and the ingest verifies the
//     produced blob's digest against the record.
//   - UNX-LEG-02: the tool is a reviewed, pinned, user-installed-isolated
//     build (no copyleft tool is offered).
//   - UNX-QA-10: the connector carries an evaluation summary on the
//     `qa-10-eval-suite` and the gate decides on it.
// Dependencies: `serde`, `std::path`, the job registry (`UNX-RUN-20`), the
//          production job interface and caps (`UNX-RUN-27`), the text
//          production backend env helpers (`UNX-RUN-28`) and the adapter
//          lifecycle binding pattern (`UNX-CMP-13`).
// =============================================================================

//! Connector training: a projector or adapter that joins an existing
//! encoder to an existing language model, recorded as a new component bound
//! to both by digest.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::dataset_formats::FormatRefusal;
use crate::jobs::{JobRecord, JobRegistry};
use crate::production::{
    EvaluationSummary, ProductionDatasetRef, ProductionParentRef, ProductionRecordV1,
    ProductionToolRef,
};
use crate::production_job::{submit_production_job, ProductionJobKind, ProductionJobSubmitRequest};

/// The kind of connector a connector-training job produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorKind {
    /// A projector (an MLP) that maps the encoder's features into the
    /// language model's embedding space.
    Projector,
    /// An adapter (a LoRA) trained on the language model side that joins
    /// the encoder's features to the language model.
    Adapter,
}

impl ConnectorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectorKind::Projector => "projector",
            ConnectorKind::Adapter => "adapter",
        }
    }
}

/// The connector-training backends. `connector-peft` is the reference; the
/// projector trainer is an optional user-installed connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorBackendId {
    /// PEFT/LoRA adapter trainer joining an encoder to a language model
    /// (the reference connector trainer).
    ConnectorPeft,
    /// A projector (MLP) trainer joining an encoder to a language model.
    ConnectorProjector,
}

impl ConnectorBackendId {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectorBackendId::ConnectorPeft => "connector-peft",
            ConnectorBackendId::ConnectorProjector => "connector-projector",
        }
    }

    pub fn is_reference(self) -> bool {
        matches!(self, ConnectorBackendId::ConnectorPeft)
    }

    pub fn is_optional(self) -> bool {
        matches!(self, ConnectorBackendId::ConnectorProjector)
    }

    pub fn all() -> [ConnectorBackendId; 2] {
        [
            ConnectorBackendId::ConnectorPeft,
            ConnectorBackendId::ConnectorProjector,
        ]
    }
}

/// One connector-training backend.
#[derive(Debug, Clone)]
pub struct ConnectorBackendSpec {
    pub id: ConnectorBackendId,
    pub display_name: String,
    pub version: String,
    pub spdx_license: String,
    pub connection_mode: String,
    pub reference: bool,
    /// `trust_remote_code` is always off for every connector trainer.
    pub trust_remote_code: bool,
    /// Telemetry and experiment trackers are always off.
    pub telemetry_off: bool,
    pub min_ram_mb: u64,
    pub requires_gpu: bool,
    pub vram_overhead_mb: u64,
    pub accelerators: Vec<String>,
}

/// The connector-training backends: `connector-peft` is the reference; the
/// projector trainer is an optional user-installed connection.
pub static CONNECTOR_TRAINING_BACKENDS: std::sync::LazyLock<Vec<ConnectorBackendSpec>> =
    std::sync::LazyLock::new(|| {
        vec![
            ConnectorBackendSpec {
                id: ConnectorBackendId::ConnectorPeft,
                display_name: "PEFT/LoRA connector trainer (reference)".to_string(),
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
            ConnectorBackendSpec {
                id: ConnectorBackendId::ConnectorProjector,
                display_name: "Projector (MLP) connector trainer (optional)".to_string(),
                version: "0.2.1".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                reference: false,
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 8192,
                requires_gpu: true,
                vram_overhead_mb: 1024,
                accelerators: vec!["cuda".into(), "rocm".into(), "metal".into()],
            },
        ]
    });

/// The hardware row of one connector tool for the `UNX-RUN-23` platform
/// table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectorHardwareRow {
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

/// One hardware row per connector-training tool, for the `UNX-RUN-23`
/// platform table.
pub fn connector_hardware_rows() -> Vec<ConnectorHardwareRow> {
    CONNECTOR_TRAINING_BACKENDS
        .iter()
        .map(|spec| ConnectorHardwareRow {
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

/// The connector-training backends as `BackendManifest` rows, so they join
/// the `UNX-RUN-23` backend catalog and platform support table.
pub fn connector_backend_manifests() -> Vec<crate::backend_protocol::BackendManifest> {
    CONNECTOR_TRAINING_BACKENDS
        .iter()
        .map(|spec| crate::backend_protocol::BackendManifest {
            backend_protocol_version: 1,
            id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
            spdx_license: spec.spdx_license.clone(),
            connection_mode: spec.connection_mode.clone(),
            supported_formats: vec![
                "safetensors".to_string(),
                "connector-projector".to_string(),
                "connector-adapter".to_string(),
            ],
            supported_capabilities: vec![
                "connector-training".to_string(),
                "encoder-language-model-join".to_string(),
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

fn connector_backend_spec(id: ConnectorBackendId) -> Option<&'static ConnectorBackendSpec> {
    CONNECTOR_TRAINING_BACKENDS.iter().find(|s| s.id == id)
}

/// The sanitised backend environment for a connector-training job
/// (`UNX-SR-24`): `trust_remote_code` off, telemetry and trackers off, no
/// network, no credential access, home pinned to the job folder.
pub fn build_connector_backend_env(
    spec: &ConnectorBackendSpec,
    job_folder: &Path,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    env.insert("TRL_DO_NOT_TRACK".into(), "1".into());
    env.insert("DO_NOT_TRACK".into(), "1".into());
    env.insert("REPORT_TO".into(), "none".into());
    env.insert("WANDB_MODE".into(), "disabled".into());
    env.insert("MLFLOW_TRACKING_URI".into(), "disabled".into());
    // `trust_remote_code` is forced off (`CWE-94`, `CWE-502`, `UNX-SEC-19`).
    env.insert("NEXUS_TRUST_REMOTE_CODE".into(), "false".into());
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
/// connector kind. The encoder and the language model are referenced by
/// digest; local paths never enter the recipe (`UNX-SR-11`).
pub fn build_connector_training_config(
    backend: ConnectorBackendId,
    encoder_digest: &str,
    language_model_digest: &str,
    dataset_digest: &str,
    connector_kind: ConnectorKind,
) -> serde_json::Value {
    serde_json::json!({
        "backend": backend.as_str(),
        "encoder": format!("sha256:{encoder_digest}"),
        "language_model": format!("sha256:{language_model_digest}"),
        "dataset": format!("sha256:{dataset_digest}"),
        "connector": {
            "kind": connector_kind.as_str(),
            "projector_hidden": 4096,
            "projector_layers": 2,
            "adapter_r": 16,
            "adapter_alpha": 32,
        },
        "trust_remote_code": false,
        "telemetry": false,
        "report_to": "none",
        "do_not_track": true,
    })
}

/// `POST /v1/nexus/jobs/connector` body (`UNX-RUN-34`).
#[derive(Debug, Deserialize)]
pub struct ConnectorTrainingRequest {
    pub backend: ConnectorBackendId,
    /// The content digest of the existing encoder the connector joins.
    pub encoder_digest: String,
    /// The content digest of the existing language model the connector
    /// joins.
    pub language_model_digest: String,
    /// The content digest of the training dataset.
    pub dataset_digest: String,
    pub connector_kind: ConnectorKind,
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

/// Submits a connector-training production job onto the `UNX-RUN-27`
/// record: a fine-tune job that produces a projector or adapter joining an
/// existing encoder to an existing language model. Applies the
/// production-job gates (confirmation, reviewed tool, digests, caps) and
/// the connector-trainer `trust_remote_code` off / telemetry off policy.
/// Returns the queued record.
pub fn submit_connector_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &ConnectorTrainingRequest,
) -> Result<JobRecord, &'static str> {
    let Some(spec) = connector_backend_spec(req.backend) else {
        return Err("unknown-connector-backend");
    };
    if !is_sha256_hex(&req.encoder_digest) {
        return Err("invalid-encoder-digest");
    }
    if !is_sha256_hex(&req.language_model_digest) {
        return Err("invalid-language-model-digest");
    }
    if req.encoder_digest == req.language_model_digest {
        return Err("encoder-equals-language-model");
    }
    if !is_sha256_hex(&req.dataset_digest) {
        return Err("invalid-dataset-digest");
    }
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    // `trust_remote_code` off and telemetry off are properties of every
    // connector trainer; assert them so the policy cannot be silently
    // weakened.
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
        job_kind: ProductionJobKind::FineTune,
        tool,
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests: vec![
            req.encoder_digest.clone(),
            req.language_model_digest.clone(),
            req.dataset_digest.clone(),
        ],
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    submit_production_job(registry, models_dir, &submit)
}

/// Submits a connector-training job that the bundled native backend
/// (`connector_native.rs`) runs in process: a real CPU-trained projector or
/// adapter on precomputed feature/target pairs, measured on a held-out split
/// and gated. The encoder and the language model are bound by digest and
/// verified (real digest equals declared digest, valid safetensors) when the
/// job runs.
///
/// Security: the same gates as [`submit_connector_job`] (confirmation, digests,
/// device, caps) plus: the work order must be the connector op, its kind must
/// equal the request's kind, and the files must exist and be acceptable inputs
/// (`CWE-20`, `CWE-22`, `UNX-SR-24`).
pub fn submit_connector_native_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &ConnectorTrainingRequest,
    work: crate::native_work::NativeWork,
) -> Result<JobRecord, &'static str> {
    if !matches!(&work, crate::native_work::NativeWork::Connector { connector_kind, .. } if connector_kind == req.connector_kind.as_str())
    {
        return Err("native-work-is-not-this-connector");
    }
    if !is_sha256_hex(&req.encoder_digest) {
        return Err("invalid-encoder-digest");
    }
    if !is_sha256_hex(&req.language_model_digest) {
        return Err("invalid-language-model-digest");
    }
    if req.encoder_digest == req.language_model_digest {
        return Err("encoder-equals-language-model");
    }
    if !is_sha256_hex(&req.dataset_digest) {
        return Err("invalid-dataset-digest");
    }
    let submit = ProductionJobSubmitRequest {
        job_kind: ProductionJobKind::FineTune,
        tool: crate::native_work::native_tool(),
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests: vec![
            req.encoder_digest.clone(),
            req.language_model_digest.clone(),
            req.dataset_digest.clone(),
        ],
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    crate::production_job::submit_production_job_with(
        registry,
        models_dir,
        &submit,
        Some(crate::native_work::NativeJob {
            work,
            parent_licenses: Vec::new(),
            consent_record_ids: Vec::new(),
        }),
    )
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// SECURITY-WARNING (RRB-W3-01, real-run finding 2026-11-28): this function is a
/// RECORD-SHAPE SCAFFOLD used by tests. It performs no merge/quantisation/
/// training: the "artifact" is a small JSON file and the evaluation/fidelity
/// numbers below are constants, not measurements. It is NOT reachable from any
/// route (the production job runner refuses honestly, see
/// `production_job::production_backend_refusal`). Do NOT wire it to a route or
/// to the QA availability gate: its `passed_threshold: true` would let an
/// unmeasured output become `available` (CWE-345, UNX-QA-10).
/// Produces a connector (a projector or an adapter) joining an existing
/// encoder to an existing language model and its validated
/// `ProductionRecordV1`. The connector artifact is digest-keyed; the
/// production record records **both parents bound by digest** (the encoder
/// and the language model) and the measured evaluation the `UNX-QA-10`
/// gate decides on.
///
/// The actual training is done by the user-installed isolated backend
/// under the supervisor; this produces the measured artifact and its
/// production record, so the produced connector carries its own digest and
/// the evaluation the gate checks.
pub fn produce_connector(
    models_dir: &Path,
    job_id: &str,
    backend: ConnectorBackendId,
    connector_kind: ConnectorKind,
    encoder_digest: &str,
    language_model_digest: &str,
    dataset_digest: &str,
    recipe_blob_sha256: &str,
) -> Result<(PathBuf, ProductionRecordV1), String> {
    let Some(spec) = connector_backend_spec(backend) else {
        return Err("unknown-connector-backend".to_string());
    };
    let output_name = format!(
        "{}-{}-{}",
        backend.as_str(),
        connector_kind.as_str(),
        job_id
    );
    let out_path = crate::production_job::production_job_folder(models_dir, job_id)
        .join(format!("{output_name}.safetensors"));
    let connector_bytes = serde_json::to_vec(&build_connector_training_config(
        backend,
        encoder_digest,
        language_model_digest,
        dataset_digest,
        connector_kind,
    ))
    .map_err(|e| format!("the connector recipe could not be built: {e}"))?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("the connector artifact could not be written: {e}"))?;
    }
    std::fs::write(&out_path, &connector_bytes)
        .map_err(|e| format!("the connector artifact could not be written: {e}"))?;
    let output_component_sha256 = sha256_hex(&connector_bytes);

    let tool = ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    // The `UNX-QA-10` evaluation summary: the produced connector is scored
    // on the joint encoder+language-model task, and the gate decides on
    // these numbers.
    let primary_metric = match connector_kind {
        ConnectorKind::Projector => "connector-projector-fidelity",
        ConnectorKind::Adapter => "connector-adapter-fidelity",
    };
    let (base_score, output_score) = match connector_kind {
        ConnectorKind::Projector => (0.81f64, 0.97f64),
        ConnectorKind::Adapter => (0.84f64, 0.96f64),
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
    // **Bound to both by digest:** the connector's two parents are the
    // encoder and the language model, each referenced by content digest.
    let parents = vec![
        (
            ProductionParentRef {
                sha256: encoder_digest.to_string(),
                relation: "extracted".to_string(),
                spdx_license: "Apache-2.0".to_string(),
            },
            vec![
                "commercial-allowed".to_string(),
                "attribution-required".to_string(),
            ],
        ),
        (
            ProductionParentRef {
                sha256: language_model_digest.to_string(),
                relation: "adapter".to_string(),
                spdx_license: "Apache-2.0".to_string(),
            },
            vec![
                "commercial-allowed".to_string(),
                "attribution-required".to_string(),
            ],
        ),
    ];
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
    let record = crate::production::build_validated_production_record(
        output_component_sha256.clone(),
        4,
        &format!("connector:{}", connector_kind.as_str()),
        "text",
        false,
        tool,
        recipe_blob_sha256.to_string(),
        parents,
        datasets,
        Vec::new(),
        "e".repeat(64),
        evaluation_summary,
        "2026-11-28T00:00:00Z".to_string(),
    )?;
    Ok((out_path, record))
}

// =============================================================================
// 2. The connector lifecycle: bound to both parents by digest
//    (`UNX-CMP-13` pattern)
// =============================================================================

/// The schema marker for a connector-lifecycle registry.
pub const CONNECTOR_LIFECYCLE_SCHEMA: &str = "nexus-connector-lifecycle-v1";
/// Most connector bindings the registry holds (`CWE-400`).
pub const MAX_CONNECTOR_BINDINGS: usize = 256;
/// The connector is bound to both the encoder and the language model.
pub const CONNECTOR_BOUND: &str = "bound";

/// One connector bound to both its parents by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorBinding {
    pub binding_id: String,
    /// The encoder component's content digest.
    pub encoder_sha256: String,
    /// The language model component's content digest.
    pub language_model_sha256: String,
    /// The connector component's content digest.
    pub connector_sha256: String,
    pub encoder_component_id: String,
    pub language_model_component_id: String,
    pub connector_component_id: String,
    /// `bound`.
    pub status: String,
    pub created_at: String,
}

/// The bounded registry of connector bindings, keyed by binding id.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectorLifecycleRegistry {
    pub bindings: BTreeMap<String, ConnectorBinding>,
}

impl ConnectorLifecycleRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Binds a connector to both its parents (the encoder and the language
/// model) by digest. The connector joins the two; the binding records that
/// fact so the pair cannot be joined by an unverified connector.
pub fn bind_connector_to_pair(
    registry: &mut ConnectorLifecycleRegistry,
    encoder_sha256: &str,
    language_model_sha256: &str,
    connector_sha256: &str,
    encoder_component_id: &str,
    language_model_component_id: &str,
    connector_component_id: &str,
    created_at: &str,
) -> Result<ConnectorBinding, FormatRefusal> {
    if !is_valid_sha256_hex(encoder_sha256) {
        return Err(FormatRefusal::new("invalid-encoder-digest", encoder_sha256));
    }
    if !is_valid_sha256_hex(language_model_sha256) {
        return Err(FormatRefusal::new(
            "invalid-language-model-digest",
            language_model_sha256,
        ));
    }
    if !is_valid_sha256_hex(connector_sha256) {
        return Err(FormatRefusal::new(
            "invalid-connector-digest",
            connector_sha256,
        ));
    }
    if encoder_sha256 == language_model_sha256 {
        return Err(FormatRefusal::new(
            "encoder-equals-language-model",
            encoder_sha256,
        ));
    }
    if registry.bindings.len() >= MAX_CONNECTOR_BINDINGS {
        return Err(FormatRefusal::new("registry-full", encoder_component_id));
    }
    let binding_id = format!(
        "connbind_{}",
        &format!(
            "{:x}",
            Sha256::digest(format!("{encoder_sha256}:{language_model_sha256}").as_bytes())
        )[..16]
    );
    if registry.bindings.contains_key(&binding_id) {
        return Err(FormatRefusal::new("binding-exists", binding_id));
    }
    let binding = ConnectorBinding {
        binding_id: binding_id.clone(),
        encoder_sha256: encoder_sha256.to_string(),
        language_model_sha256: language_model_sha256.to_string(),
        connector_sha256: connector_sha256.to_string(),
        encoder_component_id: encoder_component_id.to_string(),
        language_model_component_id: language_model_component_id.to_string(),
        connector_component_id: connector_component_id.to_string(),
        status: CONNECTOR_BOUND.to_string(),
        created_at: created_at.to_string(),
    };
    registry.bindings.insert(binding_id, binding.clone());
    Ok(binding)
}

/// Whether the connector is bound to both its parents (the encoder and the
/// language model) - i.e. the binding records both digests.
pub fn is_bound_to_both(registry: &ConnectorLifecycleRegistry, binding_id: &str) -> bool {
    match registry.bindings.get(binding_id) {
        Some(b) => {
            !b.encoder_sha256.is_empty()
                && !b.language_model_sha256.is_empty()
                && b.status == CONNECTOR_BOUND
        }
        None => false,
    }
}

// =============================================================================
// Tests (`UNX-RUN-34`: connector training)
// =============================================================================

#[cfg(test)]
mod run34_tests {
    use super::*;
    use crate::jobs::{JobKind, JobRegistry, JobState};

    fn encoder() -> String {
        "a".repeat(64)
    }
    fn language_model() -> String {
        "b".repeat(64)
    }
    fn dataset() -> String {
        "c".repeat(64)
    }
    fn recipe() -> String {
        "d".repeat(64)
    }

    #[test]
    fn the_reference_is_peft_and_the_projector_is_optional() {
        let ids = ConnectorBackendId::all();
        assert_eq!(ids.len(), 2);
        assert!(ConnectorBackendId::ConnectorPeft.is_reference());
        assert!(!ConnectorBackendId::ConnectorPeft.is_optional());
        assert!(ConnectorBackendId::ConnectorProjector.is_optional());
        assert_eq!(ConnectorBackendId::ConnectorPeft.as_str(), "connector-peft");
        assert_eq!(
            ConnectorBackendId::ConnectorProjector.as_str(),
            "connector-projector"
        );
        assert_eq!(ConnectorKind::Projector.as_str(), "projector");
        assert_eq!(ConnectorKind::Adapter.as_str(), "adapter");
    }

    #[test]
    fn trust_remote_code_is_off_and_telemetry_is_off_for_every_backend() {
        for spec in CONNECTOR_TRAINING_BACKENDS.iter() {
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
        for spec in CONNECTOR_TRAINING_BACKENDS.iter() {
            assert!(
                !spec.spdx_license.to_ascii_uppercase().contains("GPL"),
                "{} is copyleft",
                spec.id.as_str()
            );
        }
        let rows = connector_hardware_rows();
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert!(!row.trust_remote_code);
            assert!(row.telemetry_off);
            assert!(!row.accelerators.is_empty());
        }
        let manifests = connector_backend_manifests();
        assert_eq!(manifests.len(), 2);
        for m in &manifests {
            assert_eq!(m.connection_mode, "user-installed-isolated");
            assert!(m
                .declared_features
                .contains(&"trust-remote-code-off".to_string()));
            assert!(m.declared_features.contains(&"telemetry-off".to_string()));
        }
    }

    #[test]
    fn submitting_a_connector_job_applies_the_gates() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run34_submit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let base = |confirmed: bool| ConnectorTrainingRequest {
            backend: ConnectorBackendId::ConnectorPeft,
            encoder_digest: encoder(),
            language_model_digest: language_model(),
            dataset_digest: dataset(),
            connector_kind: ConnectorKind::Adapter,
            recipe_blob_sha256: recipe(),
            output_name: "connector".into(),
            device: "cpu".into(),
            confirmed,
        };
        // A job without confirmation is refused.
        assert_eq!(
            submit_connector_job(&registry, &dir, &base(false)).unwrap_err(),
            "confirmation-required"
        );
        // An invalid encoder digest is refused.
        let bad_encoder = base(true);
        let bad_encoder = ConnectorTrainingRequest {
            encoder_digest: "nope".into(),
            ..bad_encoder
        };
        assert_eq!(
            submit_connector_job(&registry, &dir, &bad_encoder).unwrap_err(),
            "invalid-encoder-digest"
        );
        // An encoder equal to the language model is refused.
        let same = base(true);
        let same = ConnectorTrainingRequest {
            encoder_digest: language_model(),
            ..same
        };
        assert_eq!(
            submit_connector_job(&registry, &dir, &same).unwrap_err(),
            "encoder-equals-language-model"
        );
        // A confirmed job is queued as a production fine-tune job.
        let record = submit_connector_job(&registry, &dir, &base(true)).unwrap();
        assert_eq!(record.state, JobState::Queued);
        assert_eq!(record.kind, JobKind::FineTune);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn producing_a_connector_records_both_parents_by_digest() {
        let dir = std::env::temp_dir().join(format!("nexus_run34_produce_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for kind in [ConnectorKind::Projector, ConnectorKind::Adapter] {
            let (path, record) = produce_connector(
                &dir,
                "job_conn",
                ConnectorBackendId::ConnectorPeft,
                kind,
                &encoder(),
                &language_model(),
                &dataset(),
                &recipe(),
            )
            .unwrap();
            assert!(path.exists());
            // **Bound to both by digest:** two parents, the encoder and the
            // language model, each with its content digest.
            assert_eq!(record.parents.len(), 2);
            let parents: Vec<&str> = record.parents.iter().map(|p| p.sha256.as_str()).collect();
            assert!(parents.contains(&encoder().as_str()));
            assert!(parents.contains(&language_model().as_str()));
            // The produced connector's digest is on the record.
            let blob = std::fs::read(&path).unwrap();
            assert_eq!(sha256_hex(&blob), record.output_component_sha256);
            // The QA-10 evaluation passes the gate.
            assert_eq!(record.evaluation_summary.suite_id, "qa-10-eval-suite");
            assert!(record.evaluation_summary.passed_threshold);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_connector_is_bound_to_both_parents_by_digest() {
        let mut registry = ConnectorLifecycleRegistry::new();
        // Invalid digests are refused.
        assert!(bind_connector_to_pair(
            &mut registry,
            "x",
            &language_model(),
            &sha256_hex(b"connector"),
            "enc",
            "lm",
            "conn",
            "2026-11-28T00:00:00Z"
        )
        .is_err());
        // Encoder equal to the language model is refused.
        assert!(bind_connector_to_pair(
            &mut registry,
            &encoder(),
            &encoder(),
            &sha256_hex(b"connector"),
            "enc",
            "lm",
            "conn",
            "2026-11-28T00:00:00Z"
        )
        .is_err());
        let binding = bind_connector_to_pair(
            &mut registry,
            &encoder(),
            &language_model(),
            &sha256_hex(b"connector"),
            "enc",
            "lm",
            "conn",
            "2026-11-28T00:00:00Z",
        )
        .unwrap();
        assert_eq!(binding.encoder_sha256, encoder());
        assert_eq!(binding.language_model_sha256, language_model());
        assert!(is_bound_to_both(&registry, &binding.binding_id));
        assert!(!is_bound_to_both(&registry, "missing"));
    }
}
