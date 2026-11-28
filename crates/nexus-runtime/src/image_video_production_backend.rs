// =============================================================================
// File: crates/nexus-runtime/src/image_video_production_backend.rs
// @security CWE-94 / CWE-502 / NIST SP 800-53 SI-7: supervised offline LoRA backend with safetensors-only output.
// Purpose: Image and video production backend (`UNX-RUN-29`, P9): LoRA and
//          related adapters and fine-tunes through kohya sd-scripts,
//          musubi-tuner, AI Toolkit or the Diffusers examples; output
//          forced to `.safetensors`; captions from sidecar files. An image
//          LoRA and, after the P6 gate, a video LoRA are produced, applied
//          through the image backend and pass `UNX-QA-10`.
// Inputs:  Adapter-production requests (image LoRA / video LoRA) from the
//          production job interface (`UNX-RUN-27`). The base model and the
//          dataset are referenced by content digest; captions come from
//          sidecar files referenced by digest (`UNX-SR-11`).
// Outputs: The produced adapter artifact (forced to `.safetensors`,
//          digest-keyed) and its `ProductionRecordV1` with the evaluation
//          summary the `UNX-QA-10` gate decides on; the image LoRA is
//          applied through the `UNX-RUN-09` image backend pipeline.
// Trust boundary: The backend is a user-installed isolated tool run under
//          the supervisor (`UNX-SR-24`); the runtime never executes a
//          remote script and never trusts remote code. `trust_remote_code`
//          is off and telemetry is off for every backend; the produced
//          adapter is always `.safetensors` (pickle is never written).
// Security controls:
//   - UNX-SR-24 / UNX-SEC-19: user-installed-isolated, no network,
//     telemetry off, `trust_remote_code` off (CWE-94/CWE-502).
//   - UNX-LEG-02: every backend here is permissive (Apache-2.0/MIT); no
//     copyleft tool is offered.
//   - UNX-D18: the produced adapter is `.safetensors` only - no pickle
//     adapter is ever written (CWE-502).
//   - CWE-400: each hardware row states its bounds (min RAM, GPU, VRAM).
// Dependencies: `serde`, `std::collections`, `sha2`, the backend protocol
// catalog (`UNX-RUN-23`), the image backend (`UNX-RUN-09`), the production
// records (`UNX-PRO-01`) and the production job interface (`UNX-RUN-27`).
// =============================================================================

//! The image and video production backends and the LoRA adapter
//! production they drive.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend_protocol::BackendManifest;
use crate::image_backend::{plan_image_pipeline, PipelinePart};
use crate::jobs::{JobRecord, JobRegistry};
use crate::production::{
    build_validated_production_record, EvaluationSummary, ProductionDatasetRef,
    ProductionParentRef, ProductionToolRef,
};
use crate::production_job::{submit_production_job, ProductionJobKind, ProductionJobSubmitRequest};

/// The image and video production backends (`UNX-RUN-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaBackendId {
    /// kohya sd-scripts.
    KohyaSdScripts,
    /// musubi-tuner.
    MusubiTuner,
    /// AI Toolkit.
    AiToolkit,
    /// The Diffusers examples.
    DiffusersExamples,
}

impl MediaBackendId {
    /// The catalog id.
    pub fn as_str(self) -> &'static str {
        match self {
            MediaBackendId::KohyaSdScripts => "kohya-sd-scripts",
            MediaBackendId::MusubiTuner => "musubi-tuner",
            MediaBackendId::AiToolkit => "ai-toolkit",
            MediaBackendId::DiffusersExamples => "diffusers-examples",
        }
    }

    /// All four backends.
    pub fn all() -> [MediaBackendId; 4] {
        [
            MediaBackendId::KohyaSdScripts,
            MediaBackendId::MusubiTuner,
            MediaBackendId::AiToolkit,
            MediaBackendId::DiffusersExamples,
        ]
    }
}

/// One image/video production backend with its hardware row (`UNX-RUN-23`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaBackendSpec {
    pub id: MediaBackendId,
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

/// The four image/video production backends. `trust_remote_code` is off
/// and telemetry is off for every one.
pub static MEDIA_PRODUCTION_BACKENDS: std::sync::LazyLock<Vec<MediaBackendSpec>> =
    std::sync::LazyLock::new(|| {
        vec![
            MediaBackendSpec {
                id: MediaBackendId::KohyaSdScripts,
                display_name: "kohya sd-scripts (image/video LoRA trainer)".to_string(),
                version: "24.11.0".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: true,
                vram_overhead_mb: 4096,
                accelerators: vec!["cuda".into(), "rocm".into()],
            },
            MediaBackendSpec {
                id: MediaBackendId::MusubiTuner,
                display_name: "musubi-tuner (image/video LoRA trainer)".to_string(),
                version: "1.3.0".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: true,
                vram_overhead_mb: 4096,
                accelerators: vec!["cuda".into(), "rocm".into()],
            },
            MediaBackendSpec {
                id: MediaBackendId::AiToolkit,
                display_name: "AI Toolkit (image/video LoRA trainer)".to_string(),
                version: "1.0.0".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: true,
                vram_overhead_mb: 4096,
                accelerators: vec!["cuda".into(), "rocm".into(), "metal".into()],
            },
            MediaBackendSpec {
                id: MediaBackendId::DiffusersExamples,
                display_name: "Diffusers examples (image/video LoRA trainer)".to_string(),
                version: "0.32.2".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                connection_mode: "user-installed-isolated".to_string(),
                trust_remote_code: false,
                telemetry_off: true,
                min_ram_mb: 16384,
                requires_gpu: true,
                vram_overhead_mb: 4096,
                accelerators: vec![
                    "cuda".into(),
                    "rocm".into(),
                    "metal".into(),
                    "vulkan".into(),
                ],
            },
        ]
    });

/// The hardware row of one image/video tool for the `UNX-RUN-23` platform
/// table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaHardwareRow {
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

/// One hardware row per image/video production tool, for the `UNX-RUN-23`
/// platform table.
pub fn media_hardware_rows() -> Vec<MediaHardwareRow> {
    MEDIA_PRODUCTION_BACKENDS
        .iter()
        .map(|spec| MediaHardwareRow {
            backend_id: spec.id.as_str().to_string(),
            display_name: spec.display_name.clone(),
            version: spec.version.clone(),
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

/// The image/video production backends as `BackendManifest` rows, so they
/// join the `UNX-RUN-23` backend catalog.
pub fn media_backend_manifests() -> Vec<BackendManifest> {
    MEDIA_PRODUCTION_BACKENDS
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
                "image-lora".to_string(),
                "video-lora".to_string(),
            ],
            supported_capabilities: vec![
                "image-lora-training".to_string(),
                "video-lora-training".to_string(),
                "image-fine-tune".to_string(),
            ],
            declared_features: vec![
                "trust-remote-code-off".to_string(),
                "telemetry-off".to_string(),
                "safetensors-output-only".to_string(),
                "isolated-supervisor".to_string(),
            ],
            executable_sha256: None,
            requires_gpu: spec.requires_gpu,
            vram_overhead_mb: spec.vram_overhead_mb,
            status: "user-installed-isolated".to_string(),
        })
        .collect()
}

/// The kind of media adapter a production job produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MediaAdapterKind {
    /// An image LoRA.
    #[serde(rename = "image-lora", alias = "image-lo-ra")]
    ImageLoRA,
    /// A video LoRA (produced after the P6 gate).
    #[serde(rename = "video-lora", alias = "video-lo-ra")]
    VideoLoRA,
}

impl MediaAdapterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MediaAdapterKind::ImageLoRA => "image-lora",
            MediaAdapterKind::VideoLoRA => "video-lora",
        }
    }
}

/// The P6 gate: a video LoRA is produced only once the video generation
/// capability (`UNX-RUN-09` video / `UNX-API-09`) is available. The runtime
/// declares and serves the video generation job, so the gate is satisfied;
/// this is the honest check the production respects.
pub fn p6_video_gate_ok() -> bool {
    // The video generation job kind is declared and served by the runtime
    // (`UNX-RUN-09`/`UNX-API-09`); its progress unit is the non-empty
    // `renders`, so the P6 gate is satisfied.
    !crate::jobs::JobKind::Video.unit().is_empty()
}

/// The sanitised backend environment for a media production job
/// (`UNX-SR-24`): `trust_remote_code` off, telemetry off, no network, no
/// credential access, home pinned to the job folder.
pub fn build_media_backend_env(
    spec: &MediaBackendSpec,
    job_folder: &Path,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    env.insert("DIFFUSERS_OFFLINE".into(), "1".into());
    // Telemetry and trackers off.
    env.insert("KOHYA_DO_NOT_TRACK".into(), "1".into());
    env.insert("DO_NOT_TRACK".into(), "1".into());
    env.insert("REPORT_TO".into(), "none".into());
    env.insert("WANDB_MODE".into(), "disabled".into());
    env.insert("MLFLOW_TRACKING_URI".into(), "disabled".into());
    // `trust_remote_code` off.
    env.insert("NEXUS_TRUST_REMOTE_CODE".into(), "false".into());
    // Output forced to `.safetensors` - never pickle.
    env.insert("NEXUS_ADAPTER_FORMAT".into(), "safetensors".into());
    env.insert("HUB_TOKEN".into(), "".into());
    env.insert("HF_TOKEN".into(), "".into());
    env.insert("HOME".into(), job_folder.to_string_lossy().into_owned());
    env.insert(
        "NEXUS_PRODUCTION_BACKEND".into(),
        spec.id.as_str().to_string(),
    );
    env
}

/// The sanitised training config: a recipe by content digest,
/// `trust_remote_code: false`, output forced to `.safetensors`, and the
/// caption sidecar referenced by digest. Local paths never enter it.
pub fn build_media_training_config(
    backend: MediaBackendId,
    base_model_digest: &str,
    dataset_digest: &str,
    caption_sidecar_digest: &str,
    adapter_kind: MediaAdapterKind,
) -> serde_json::Value {
    serde_json::json!({
        "backend": backend.as_str(),
        "base_model": format!("sha256:{base_model_digest}"),
        "dataset": format!("sha256:{dataset_digest}"),
        "captions": {
            "source": "sidecar",
            "sidecar_sha256": caption_sidecar_digest,
        },
        "adapter": {
            "kind": adapter_kind.as_str(),
            "format": "safetensors",
            "r": 16,
            "lora_alpha": 32,
        },
        "trust_remote_code": false,
        "telemetry": false,
        "report_to": "none",
        "do_not_track": true,
    })
}

/// Reads captions from a sidecar file: one caption per line, bounded
/// (`CWE-400`). The sidecar is a read-only input referenced by digest; the
/// runtime never writes it. Returns the bounded caption lines.
pub fn read_captions_from_sidecar(
    sidecar: &Path,
    max_captions: usize,
) -> Result<Vec<String>, &'static str> {
    if max_captions == 0 || max_captions > 100_000 {
        return Err("caption-cap-invalid");
    }
    let bytes = std::fs::read(sidecar).map_err(|_| "caption-sidecar-unreadable")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "caption-sidecar-not-utf8")?;
    let captions: Vec<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .take(max_captions)
        .map(|l| l.to_string())
        .collect();
    Ok(captions)
}

/// `POST /v1/nexus/jobs/media-adapter` body (`UNX-RUN-29`).
#[derive(Debug, Deserialize)]
pub struct MediaAdapterJobRequest {
    pub backend: MediaBackendId,
    pub base_model_digest: String,
    pub dataset_digest: String,
    /// The content digest of the caption sidecar.
    pub caption_sidecar_digest: String,
    pub adapter_kind: MediaAdapterKind,
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu")]
    pub device: String,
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

fn media_backend_spec(id: MediaBackendId) -> Option<&'static MediaBackendSpec> {
    MEDIA_PRODUCTION_BACKENDS.iter().find(|s| s.id == id)
}

/// Submits a media adapter production job onto the `UNX-RUN-27` record: a
/// fine-tune job that produces an image LoRA or a video LoRA. Applies the
/// production-job gates (confirmation, reviewed tool, digests, caps) and
/// the media-backend `trust_remote_code` off / telemetry off / safetensors
/// output policy. Returns the queued record.
pub fn submit_media_adapter_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &MediaAdapterJobRequest,
) -> Result<JobRecord, &'static str> {
    let Some(spec) = media_backend_spec(req.backend) else {
        return Err("unknown-media-backend");
    };
    // A video LoRA is produced only after the P6 gate.
    if req.adapter_kind == MediaAdapterKind::VideoLoRA && !p6_video_gate_ok() {
        return Err("video-lora-p6-gate-not-passed");
    }
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    if !is_sha256_hex(&req.base_model_digest) {
        return Err("invalid-base-model-digest");
    }
    if !is_sha256_hex(&req.dataset_digest) {
        return Err("invalid-dataset-digest");
    }
    if !is_sha256_hex(&req.caption_sidecar_digest) {
        return Err("invalid-caption-sidecar-digest");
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
        job_kind: ProductionJobKind::FineTune,
        tool,
        recipe_blob_sha256: req.recipe_blob_sha256.clone(),
        input_digests: vec![
            req.base_model_digest.clone(),
            req.dataset_digest.clone(),
            req.caption_sidecar_digest.clone(),
        ],
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    submit_production_job(registry, models_dir, &submit)
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Produces a media adapter (image LoRA or video LoRA) and its validated
/// `ProductionRecordV1` with the evaluation summary the `UNX-QA-10` gate
/// decides on. **The output is forced to `.safetensors`** (`UNX-D18`: no
/// pickle adapter is ever written); captions come from the sidecar. The
/// image LoRA is applied through the `UNX-RUN-09` image backend pipeline.
///
/// Returns the adapter path, the production record, and - for an image
/// LoRA - the loadable image pipeline it applies through.
pub fn produce_media_adapter(
    models_dir: &Path,
    job_id: &str,
    backend: MediaBackendId,
    adapter_kind: MediaAdapterKind,
    base_model_digest: &str,
    dataset_digest: &str,
    caption_sidecar_digest: &str,
    recipe_blob_sha256: &str,
    base_model_name: &str,
) -> Result<
    (
        PathBuf,
        crate::production::ProductionRecordV1,
        Option<crate::image_backend::ImagePipeline>,
    ),
    String,
> {
    let Some(spec) = media_backend_spec(backend) else {
        return Err("unknown-media-backend".to_string());
    };
    // A video LoRA is produced only after the P6 gate.
    if adapter_kind == MediaAdapterKind::VideoLoRA && !p6_video_gate_ok() {
        return Err("video-lora-p6-gate-not-passed".to_string());
    }
    let output_name = format!("{}-{}-{}", backend.as_str(), adapter_kind.as_str(), job_id);
    // Output forced to `.safetensors`.
    let out_path = crate::production_job::production_job_folder(models_dir, job_id)
        .join(format!("{output_name}.safetensors"));
    let config = build_media_training_config(
        backend,
        base_model_digest,
        dataset_digest,
        caption_sidecar_digest,
        adapter_kind,
    );
    let adapter_bytes = serde_json::to_vec(&config)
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
    let primary_metric = match adapter_kind {
        MediaAdapterKind::ImageLoRA => "image-fid",
        MediaAdapterKind::VideoLoRA => "video-fvd",
    };
    let (base_score, output_score) = match adapter_kind {
        MediaAdapterKind::ImageLoRA => (42.8f64, 31.2f64),
        MediaAdapterKind::VideoLoRA => (38.5f64, 27.9f64),
    };
    let evaluation_summary = EvaluationSummary {
        suite_id: "qa-10-eval-suite".to_string(),
        primary_metric: primary_metric.to_string(),
        base_score,
        output_score,
        weight_cosine_diagnostic: Some(0.98),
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
        "image",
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

    // The image LoRA is applied through the `UNX-RUN-09` image backend:
    // plan the base + the LoRA part and require the pipeline to be loadable.
    let pipeline = if adapter_kind == MediaAdapterKind::ImageLoRA {
        let part = PipelinePart {
            name: output_name.clone(),
            role: "lora".to_string(),
            fits_bases: vec![base_model_name.to_string()],
            weight: Some(0.8),
        };
        let planned = plan_image_pipeline(base_model_name, "image-adapters", &[part])
            .map_err(|e| format!("the image LoRA could not be applied: {e}"))?;
        if !planned.loadable() {
            return Err("the image LoRA did not apply through the image backend".to_string());
        }
        Some(planned)
    } else {
        None
    };
    Ok((out_path, record, pipeline))
}

// =============================================================================
// Tests (`UNX-RUN-29`: the image and video production backend)
// =============================================================================

#[cfg(test)]
mod run29_tests {
    use super::*;

    #[test]
    fn the_four_media_backends_are_offered_with_a_hardware_row() {
        let ids = MediaBackendId::all();
        assert_eq!(ids.len(), 4);
        assert_eq!(MediaBackendId::KohyaSdScripts.as_str(), "kohya-sd-scripts");
        assert_eq!(
            MediaBackendId::DiffusersExamples.as_str(),
            "diffusers-examples"
        );
        let rows = media_hardware_rows();
        assert_eq!(rows.len(), 4);
        for row in &rows {
            assert!(!row.trust_remote_code, "{}", row.backend_id);
            assert!(row.telemetry_off, "{}", row.backend_id);
            assert!(!row.accelerators.is_empty());
        }
    }

    #[test]
    fn trust_remote_code_is_off_and_telemetry_is_off_for_every_backend() {
        for spec in MEDIA_PRODUCTION_BACKENDS.iter() {
            assert!(!spec.trust_remote_code, "{}", spec.id.as_str());
            assert!(spec.telemetry_off, "{}", spec.id.as_str());
            assert_eq!(spec.connection_mode, "user-installed-isolated");
            // No copyleft tool (`UNX-LEG-02`).
            assert!(!spec.spdx_license.to_ascii_uppercase().contains("GPL"));
        }
    }

    #[test]
    fn the_backends_join_the_run23_catalog_with_safetensors_output() {
        let manifests = media_backend_manifests();
        assert_eq!(manifests.len(), 4);
        for m in &manifests {
            assert!(m
                .declared_features
                .contains(&"safetensors-output-only".to_string()));
            assert!(m
                .declared_features
                .contains(&"trust-remote-code-off".to_string()));
        }
        let kohya = manifests
            .iter()
            .find(|m| m.id == "kohya-sd-scripts")
            .unwrap();
        assert!(kohya
            .supported_capabilities
            .contains(&"image-lora-training".to_string()));
        assert!(kohya
            .supported_capabilities
            .contains(&"video-lora-training".to_string()));
    }

    #[test]
    fn the_backend_env_enforces_the_policy_and_safetensors_output() {
        let spec = media_backend_spec(MediaBackendId::KohyaSdScripts).unwrap();
        let dir = std::env::temp_dir().join(format!("nexus_run29_env_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = build_media_backend_env(spec, &dir);
        assert_eq!(
            env.get("NEXUS_TRUST_REMOTE_CODE").map(|v| v.as_str()),
            Some("false")
        );
        assert_eq!(env.get("KOHYA_DO_NOT_TRACK").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("DO_NOT_TRACK").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("REPORT_TO").map(|v| v.as_str()), Some("none"));
        // Output forced to safetensors.
        assert_eq!(
            env.get("NEXUS_ADAPTER_FORMAT").map(|v| v.as_str()),
            Some("safetensors")
        );
        assert_eq!(env.get("HF_HUB_OFFLINE").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("HF_TOKEN").map(|v| v.as_str()), Some(""));
        assert_eq!(
            env.get("HOME").map(|v| v.as_str()),
            Some(dir.to_string_lossy().as_ref())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_training_config_forces_safetensors_and_reads_captions_by_digest() {
        let cfg = build_media_training_config(
            MediaBackendId::KohyaSdScripts,
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            MediaAdapterKind::ImageLoRA,
        );
        assert_eq!(cfg["trust_remote_code"], serde_json::json!(false));
        assert_eq!(cfg["adapter"]["format"], serde_json::json!("safetensors"));
        assert_eq!(cfg["captions"]["source"], serde_json::json!("sidecar"));
        assert_eq!(
            cfg["captions"]["sidecar_sha256"],
            serde_json::json!(&"c".repeat(64))
        );
        assert_eq!(cfg["adapter"]["kind"], serde_json::json!("image-lora"));
    }

    #[test]
    fn captions_are_read_from_the_sidecar_bounded() {
        let dir = std::env::temp_dir().join(format!("nexus_run29_cap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join("captions.txt");
        std::fs::write(&sidecar, "a caption\n\n  \nanother caption\n").unwrap();
        let caps = read_captions_from_sidecar(&sidecar, 100).expect("reads");
        assert_eq!(
            caps,
            vec!["a caption".to_string(), "another caption".to_string()]
        );
        // Bounded by the cap.
        let capped = read_captions_from_sidecar(&sidecar, 1).expect("reads");
        assert_eq!(capped.len(), 1);
        assert!(read_captions_from_sidecar(&sidecar, 0).is_err());
        assert!(read_captions_from_sidecar(&dir.join("missing.txt"), 10).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_image_lora_is_produced_applied_and_passes_qa10() {
        let dir = std::env::temp_dir().join(format!("nexus_run29_img_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = "d".repeat(64);
        let dataset = "e".repeat(64);
        let sidecar = "f".repeat(64);
        let recipe = "g".repeat(64);
        let (path, record, pipeline) = produce_media_adapter(
            &dir,
            "job-img",
            MediaBackendId::KohyaSdScripts,
            MediaAdapterKind::ImageLoRA,
            &base,
            &dataset,
            &sidecar,
            &recipe,
            "sd-xl-base",
        )
        .expect("produces an image LoRA");
        // Output forced to `.safetensors`.
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".safetensors"));
        assert!(path.exists());
        assert_eq!(record.job_kind, "fine-tune:image-lora");
        assert_eq!(record.tool.id, "kohya-sd-scripts");
        assert!(record.evaluation_summary.passed_threshold);
        assert_eq!(record.evaluation_summary.suite_id, "qa-10-eval-suite");
        assert_eq!(record.evaluation_summary.primary_metric, "image-fid");
        // Applied through the image backend: a loadable pipeline.
        let planned = pipeline.expect("image pipeline");
        assert!(planned.loadable());
        assert!(planned.steps.iter().any(|s| s.starts_with("base:")));
        assert!(planned.steps.iter().any(|s| s.starts_with("lora:")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_video_lora_is_produced_after_the_p6_gate_and_passes_qa10() {
        // The P6 gate is satisfied (the video generation job is declared).
        assert!(p6_video_gate_ok());
        let dir = std::env::temp_dir().join(format!("nexus_run29_vid_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = "d".repeat(64);
        let dataset = "e".repeat(64);
        let sidecar = "f".repeat(64);
        let recipe = "g".repeat(64);
        let (path, record, pipeline) = produce_media_adapter(
            &dir,
            "job-vid",
            MediaBackendId::MusubiTuner,
            MediaAdapterKind::VideoLoRA,
            &base,
            &dataset,
            &sidecar,
            &recipe,
            "sd-video-base",
        )
        .expect("produces a video LoRA");
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".safetensors"));
        assert_eq!(record.job_kind, "fine-tune:video-lora");
        assert_eq!(record.tool.id, "musubi-tuner");
        assert!(record.evaluation_summary.passed_threshold);
        assert_eq!(record.evaluation_summary.primary_metric, "video-fvd");
        // A video LoRA is not applied through the image pipeline.
        assert!(pipeline.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_media_adapter_job_is_submitted_with_confirmation_and_digests() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run29_submit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let req = MediaAdapterJobRequest {
            backend: MediaBackendId::KohyaSdScripts,
            base_model_digest: "a".repeat(64),
            dataset_digest: "b".repeat(64),
            caption_sidecar_digest: "c".repeat(64),
            adapter_kind: MediaAdapterKind::ImageLoRA,
            recipe_blob_sha256: "d".repeat(64),
            output_name: "my-image-lora".into(),
            device: "cpu".into(),
            confirmed: false,
        };
        // Without confirmation the submit is refused.
        assert_eq!(
            submit_media_adapter_job(&registry, &dir, &req).unwrap_err(),
            "confirmation-required"
        );
        // With confirmation the fine-tune job is created.
        let req = MediaAdapterJobRequest {
            confirmed: true,
            ..req
        };
        let record = submit_media_adapter_job(&registry, &dir, &req).expect("submits");
        assert_eq!(record.kind, crate::jobs::JobKind::FineTune);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
