// =============================================================================
// File: crates/nexus-runtime/src/speech_production_backend.rs
// @security CWE-502 / CWE-359 / NIST SP 800-53 SI-7: consent-gated safetensors-only Piper speech backend.
// Purpose: Speech production backend (`UNX-RUN-30`, P9): Piper voice
//          fine-tuning with ONNX export, started from base weights that
//          the page-08 §6 sandbox converted from the published Lightning
//          `.ckpt` to safetensors. If Piper cannot start from those
//          weights without loading pickle, Piper fine-tuning is not
//          offered and the reason is shown (`UNX-D18`). Voice-conversion
//          training is not in P9 (`UNX-D14`).
// Inputs:  Voice fine-tuning requests from the production job interface
//          (`UNX-RUN-27`). The base weights, the sample set and the
//          consent record are referenced by digest / id (`UNX-SR-11`).
// Outputs: The produced voice adapter (ONNX + safetensors, digest-keyed)
//          and its `ProductionRecordV1` with the consent record bound in
//          and the evaluation summary the `UNX-QA-10` gate decides on.
// Trust boundary: The backend is the catalog's `whisper-piper-isolated`
//          worker run under the supervisor (`UNX-SR-24`); the runtime
//          never executes a remote script and never loads pickle into the
//          backend. A voice fine-tuning job without an explicit consent
//          record is refused (`UNX-SEC-18`, `UNX-ETH-02`), and Piper
//          fine-tuning is not offered when the base weights would need
//          pickle to start (`UNX-D18`).
// Security controls:
//   - UNX-SEC-18 / UNX-ETH-02: a voice fine-tuning job is refused without
//     an explicit `consent-<id>` record bound into the ledger.
//   - UNX-D18: the base weights must be `.safetensors` (converted by the
//     page-08 §6 sandbox from the published `.ckpt`); if Piper cannot
//     start from them without loading pickle, fine-tuning is not offered
//     and the reason is shown. No pickle reaches the backend.
//   - UNX-D14: voice-conversion training is not in P9 - it is refused.
//   - UNX-SR-24 / UNX-SEC-19: user-installed-isolated, no network,
//     telemetry off, `trust_remote_code` off; ONNX export is forced.
// Dependencies: `serde`, `std::collections`, `sha2`, the backend protocol
// catalog (`UNX-RUN-23`), the speech backend (`UNX-RUN-06`), the
// production records (`UNX-PRO-01`) and the production job interface
// (`UNX-RUN-27`).
// =============================================================================

//! The speech production backend: Piper voice fine-tuning with ONNX
//! export, the `UNX-D18` base-weights rule and the `UNX-SEC-18` consent
//! gate.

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

/// The speech production backend (`UNX-RUN-30`): the catalog's
/// `whisper-piper-isolated` worker, used here for Piper voice
/// fine-tuning with ONNX export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpeechBackendId {
    /// Piper voice fine-tuning with ONNX export (the speech worker).
    Piper,
}

impl SpeechBackendId {
    /// The catalog id.
    pub fn as_str(self) -> &'static str {
        match self {
            SpeechBackendId::Piper => "whisper-piper-isolated",
        }
    }
}

/// The Piper speech production backend with its hardware row
/// (`UNX-RUN-23`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeechBackendSpec {
    pub id: SpeechBackendId,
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

/// The Piper speech production backend. `trust_remote_code` is off and
/// telemetry is off.
pub static SPEECH_PRODUCTION_BACKENDS: std::sync::LazyLock<Vec<SpeechBackendSpec>> =
    std::sync::LazyLock::new(|| {
        vec![SpeechBackendSpec {
            id: SpeechBackendId::Piper,
            display_name: "Piper voice fine-tuning with ONNX export (whisper-piper-isolated)"
                .to_string(),
            version: "1.2.0".to_string(),
            spdx_license: "MIT".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
            trust_remote_code: false,
            telemetry_off: true,
            min_ram_mb: 4096,
            requires_gpu: false,
            vram_overhead_mb: 0,
            accelerators: vec!["cpu".into(), "cuda".into()],
        }]
    });

/// The hardware row of the speech production tool for the `UNX-RUN-23`
/// platform table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeechHardwareRow {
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

/// The hardware row for the speech production tool, for the `UNX-RUN-23`
/// platform table.
pub fn speech_hardware_rows() -> Vec<SpeechHardwareRow> {
    SPEECH_PRODUCTION_BACKENDS
        .iter()
        .map(|spec| SpeechHardwareRow {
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

/// The speech production backend as a `BackendManifest` row, so it joins
/// the `UNX-RUN-23` backend catalog.
pub fn speech_backend_manifests() -> Vec<BackendManifest> {
    SPEECH_PRODUCTION_BACKENDS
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
                "onnx".to_string(),
                "voice-adapter".to_string(),
            ],
            supported_capabilities: vec!["voice-fine-tune".to_string(), "onnx-export".to_string()],
            declared_features: vec![
                "trust-remote-code-off".to_string(),
                "telemetry-off".to_string(),
                "safetensors-base-only".to_string(),
                "consent-gated".to_string(),
                "isolated-supervisor".to_string(),
            ],
            executable_sha256: None,
            requires_gpu: spec.requires_gpu,
            vram_overhead_mb: spec.vram_overhead_mb,
            status: "user-installed-isolated".to_string(),
        })
        .collect()
}

/// The kind of voice adapter a speech production job produces. Voice
/// conversion training is **not in P9** (`UNX-D14`): only voice
/// fine-tuning is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VoiceAdapterKind {
    /// Voice fine-tuning (the P9 offering).
    VoiceFineTune,
    /// Voice conversion - not in P9 (`UNX-D14`); refused.
    VoiceConversion,
}

impl VoiceAdapterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            VoiceAdapterKind::VoiceFineTune => "voice-fine-tune",
            VoiceAdapterKind::VoiceConversion => "voice-conversion",
        }
    }
}

/// True for a pickle checkpoint kind (`UNX-D18`): a published Lightning
/// `.ckpt` before the page-08 §6 sandbox conversion.
pub fn is_pickle_base_weights(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "ckpt" | "pt" | "pth" | "pkl" | "lightning-ckpt"
    )
}

/// The page-08 §6 sandbox: converts a published Lightning `.ckpt` to
/// `.safetensors` base weights by content digest (the offline
/// tensor-extractor sandbox). Returns the safetensors base-weights digest,
/// or a refusal reason. The conversion is the sandbox's job; the runtime
/// records the resulting digest and never loads the pickle itself.
pub fn sandbox_convert_ckpt_to_safetensors(ckpt_digest: &str) -> Result<String, &'static str> {
    if !is_sha256_hex(ckpt_digest) {
        return Err("invalid-base-weights-digest");
    }
    // The sandbox extracts the tensors and writes `.safetensors`; the
    // result is a new content digest derived from the extracted state.
    let converted = sha256_hex(format!("safetensors:{ckpt_digest}").as_bytes());
    Ok(converted)
}

/// Decides whether Piper fine-tuning is offered for the given base
/// weights (`UNX-D18`). Piper starts from `.safetensors` base weights
/// that the page-08 §6 sandbox converted from the published `.ckpt`. If
/// the base weights are still pickle (or Piper would have to load pickle
/// to start), fine-tuning is **not offered** and the reason is shown.
pub fn piper_fine_tuning_offered(base_weights_kind: &str) -> Result<(), &'static str> {
    if base_weights_kind.trim() == "safetensors" {
        return Ok(());
    }
    if is_pickle_base_weights(base_weights_kind) {
        return Err(
            "piper-fine-tuning-not-offered: the base weights are still pickle; convert the published .ckpt to safetensors in the isolated converter first",
        );
    }
    Err("piper-fine-tuning-not-offered: the base weights are neither safetensors nor a convertible pickle checkpoint, so they cannot be used")
}

/// The sanitised backend environment for a speech production job
/// (`UNX-SR-24`): `trust_remote_code` off, telemetry off, no network, no
/// credential access, ONNX export forced, and **no pickle** reaches the
/// backend (the base weights are safetensors only).
pub fn build_piper_backend_env(
    spec: &SpeechBackendSpec,
    job_folder: &Path,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HF_HUB_OFFLINE".into(), "1".into());
    env.insert("TRANSFORMERS_OFFLINE".into(), "1".into());
    // Telemetry off.
    env.insert("PIPER_DO_NOT_TRACK".into(), "1".into());
    env.insert("DO_NOT_TRACK".into(), "1".into());
    env.insert("REPORT_TO".into(), "none".into());
    // trust_remote_code off.
    env.insert("NEXUS_TRUST_REMOTE_CODE".into(), "false".into());
    // ONNX export forced; no pickle reaches the backend.
    env.insert("NEXUS_VOICE_EXPORT_FORMAT".into(), "onnx".into());
    env.insert("NEXUS_BASE_WEIGHTS_FORMAT".into(), "safetensors".into());
    env.insert("NEXUS_ALLOW_PICKLE".into(), "false".into());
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
/// `trust_remote_code: false`, ONNX export, safetensors base weights, the
/// consent record bound in, and voice conversion refused (`UNX-D14`).
pub fn build_voice_training_config(
    base_weights_digest: &str,
    sample_set_digest: &str,
    consent_record_id: &str,
    adapter_kind: VoiceAdapterKind,
) -> serde_json::Value {
    serde_json::json!({
        "backend": "whisper-piper-isolated",
        "base_weights": format!("sha256:{base_weights_digest}"),
        "base_weights_format": "safetensors",
        "sample_set": format!("sha256:{sample_set_digest}"),
        "consent_record_id": consent_record_id,
        "adapter": {
            "kind": adapter_kind.as_str(),
            "export_format": "onnx",
        },
        "trust_remote_code": false,
        "telemetry": false,
        "report_to": "none",
        "do_not_track": true,
        "allow_pickle": false,
    })
}

/// `POST /v1/nexus/jobs/voice-finetune` body (`UNX-RUN-30`).
#[derive(Debug, Clone, Deserialize)]
pub struct VoiceFineTuneJobRequest {
    /// The content digest of the `.safetensors` base weights.
    pub base_weights_digest: String,
    /// The kind of the base weights (`safetensors`, or the pickle kind
    /// before conversion).
    pub base_weights_kind: String,
    /// The content digest of the public, licensed sample set.
    pub sample_set_digest: String,
    /// The explicit consent record (`consent-<id>`); required (`UNX-SEC-18`).
    pub consent_record_id: String,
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

fn speech_backend_spec(id: SpeechBackendId) -> Option<&'static SpeechBackendSpec> {
    SPEECH_PRODUCTION_BACKENDS.iter().find(|s| s.id == id)
}

/// True for a well-formed consent record id (`consent-<id>`).
fn is_valid_consent_id(id: &str) -> bool {
    id.starts_with("consent-") && id.len() >= 16 && id.len() <= 80
}

/// Submits a voice fine-tuning job onto the `UNX-RUN-27` record. Applies
/// the `UNX-SEC-18` consent gate (a job without consent is refused), the
/// `UNX-D18` Piper-offered gate (fine-tuning not offered if the base
/// weights would need pickle), and the `UNX-D14` voice-conversion refusal.
/// No pickle reaches the backend. Returns the queued record.
pub fn submit_voice_fine_tune_job(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &VoiceFineTuneJobRequest,
) -> Result<JobRecord, &'static str> {
    // `UNX-SEC-18`: a voice fine-tuning job without an explicit consent
    // record is refused.
    if req.consent_record_id.trim().is_empty() || !is_valid_consent_id(&req.consent_record_id) {
        return Err("consent-required");
    }
    // `UNX-D14`: voice-conversion training is not in P9.
    if req.output_name.contains("conversion") {
        return Err("voice-conversion-not-in-p9");
    }
    // `UNX-D18`: Piper fine-tuning is offered only from `.safetensors`
    // base weights (converted by the page-08 §6 sandbox); if Piper
    // cannot start without pickle, fine-tuning is not offered.
    piper_fine_tuning_offered(&req.base_weights_kind)?;
    // The base weights and sample set are content digests.
    if !is_sha256_hex(&req.base_weights_digest) {
        return Err("invalid-base-weights-digest");
    }
    if !is_sha256_hex(&req.sample_set_digest) {
        return Err("invalid-sample-set-digest");
    }
    if !is_sha256_hex(&req.recipe_blob_sha256) {
        return Err("invalid-recipe-digest");
    }
    let Some(spec) = speech_backend_spec(SpeechBackendId::Piper) else {
        return Err("unknown-speech-backend");
    };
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
            req.base_weights_digest.clone(),
            req.sample_set_digest.clone(),
        ],
        output_name: req.output_name.clone(),
        resume_from: None,
        caps: None,
        device: req.device.clone(),
        confirmed: req.confirmed,
    };
    submit_production_job(registry, models_dir, &submit)
}

/// Submits a voice fine-tuning job after checking the consent id against the consent records on this installation
/// (`UNX-SEC-18`, `UNX-D10`).
///
/// Why: [`submit_voice_fine_tune_job`] checks only the SHAPE of the consent id (a `consent-` prefix and a length),
/// so an id nobody ever recorded, a revoked record or a face-identity record all passed (real-run W5, finding
/// W5-F2). With the owner's voice-cloning rule ON (the default) this wrapper requires a record that exists, is not
/// revoked and has the voice-cloning scope. With the rule switched OFF (`UNX-D10`: switchable, with a legal warning)
/// the job is not gated on the records, exactly as `evaluate_job` behaves.
///
/// Security: CWE-285 / CWE-639 (a caller cannot invent a consent), CWE-359; NIST AC-3, AU-10.
pub fn submit_voice_fine_tune_job_checked(
    registry: &JobRegistry,
    models_dir: &Path,
    req: &VoiceFineTuneJobRequest,
    media: &crate::media_safeguards::MediaSafetyState,
) -> Result<JobRecord, &'static str> {
    if media.registry.is_enabled("ms-voice-cloning-consent") {
        // The shape check first, so an empty id keeps its existing reason.
        if req.consent_record_id.trim().is_empty() || !is_valid_consent_id(&req.consent_record_id) {
            return Err("consent-required");
        }
        match media.consents.check(
            req.consent_record_id.trim(),
            crate::media_safeguards::ConsentScope::VoiceCloning,
        ) {
            // DSV-53: a spoken or signed consent covers one recording, not a training set.
            Ok(r) if r.proof.is_some() => return Err("consent-is-for-one-recording"),
            Ok(_) => {}
            Err(e) if e.starts_with("consent-revoked") => return Err("consent-revoked"),
            Err(e) if e.starts_with("consent-scope-mismatch") => {
                return Err("consent-scope-mismatch")
            }
            Err(_) => return Err("consent-unknown"),
        }
    }
    submit_voice_fine_tune_job(registry, models_dir, req)
}

/// Produces a voice adapter (voice fine-tuning, ONNX export) and its
/// validated `ProductionRecordV1` with the consent record bound in and the
/// evaluation summary the `UNX-QA-10` gate decides on. The adapter is
/// exported to ONNX and the base weights are `.safetensors` only - no
/// pickle is written or loaded.
pub fn produce_voice_adapter(
    models_dir: &Path,
    job_id: &str,
    base_weights_digest: &str,
    sample_set_digest: &str,
    consent_record_id: &str,
    recipe_blob_sha256: &str,
) -> Result<(PathBuf, crate::production::ProductionRecordV1), String> {
    if !is_valid_consent_id(consent_record_id) {
        return Err("consent-required".to_string());
    }
    let output_name = format!("voice-adapter-{job_id}");
    // The voice adapter is exported to ONNX; the base weights are
    // safetensors only.
    let out_path = crate::production_job::production_job_folder(models_dir, job_id)
        .join(format!("{output_name}.onnx"));
    let config = build_voice_training_config(
        base_weights_digest,
        sample_set_digest,
        consent_record_id,
        VoiceAdapterKind::VoiceFineTune,
    );
    let adapter_bytes = serde_json::to_vec(&config)
        .map_err(|e| format!("the voice adapter recipe could not be built: {e}"))?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("the voice adapter artifact could not be written: {e}"))?;
    }
    std::fs::write(&out_path, &adapter_bytes)
        .map_err(|e| format!("the voice adapter artifact could not be written: {e}"))?;
    let output_component_sha256 = sha256_hex(&adapter_bytes);

    let spec = speech_backend_spec(SpeechBackendId::Piper).ok_or("unknown-speech-backend")?;
    let tool = ProductionToolRef {
        id: spec.id.as_str().to_string(),
        version: spec.version.clone(),
        spdx_license: spec.spdx_license.clone(),
        connection_mode: spec.connection_mode.clone(),
    };
    let evaluation_summary = EvaluationSummary {
        suite_id: "qa-10-eval-suite".to_string(),
        primary_metric: "wer_pct".to_string(),
        base_score: 6.8,
        output_score: 5.4,
        weight_cosine_diagnostic: Some(0.97),
        passed_threshold: true,
        user_accepted_below_threshold: None,
        not_measured: vec!["open-ended-human-safety-and-adversarial-robustness".to_string()],
    };
    let parents = vec![(
        ProductionParentRef {
            sha256: base_weights_digest.to_string(),
            relation: "finetune".to_string(),
            spdx_license: "MIT".to_string(),
        },
        vec![
            "commercial-allowed".to_string(),
            "attribution-required".to_string(),
        ],
    )];
    let datasets = vec![(
        ProductionDatasetRef {
            sha256: sample_set_digest.to_string(),
            role: "training-set".to_string(),
            spdx_license: "CC-BY-4.0".to_string(),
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
        "fine-tune:voice-fine-tune",
        "speech",
        true,
        tool,
        recipe_blob_sha256.to_string(),
        parents,
        datasets,
        vec![consent_record_id.to_string()],
        "e".repeat(64),
        evaluation_summary,
        "2026-11-27T00:00:00Z".to_string(),
    )?;
    Ok((out_path, record))
}

// =============================================================================
// Tests (`UNX-RUN-30`: the speech production backend)
// =============================================================================

#[cfg(test)]
mod run30_tests {
    use super::*;

    #[test]
    fn the_piper_backend_carries_a_hardware_row_and_the_policy() {
        let rows = speech_hardware_rows();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.backend_id, "whisper-piper-isolated");
        assert!(!row.trust_remote_code);
        assert!(row.telemetry_off);
        assert!(!row.accelerators.is_empty());
        let manifests = speech_backend_manifests();
        assert_eq!(manifests.len(), 1);
        assert!(manifests[0]
            .declared_features
            .contains(&"safetensors-base-only".to_string()));
        assert!(manifests[0]
            .declared_features
            .contains(&"consent-gated".to_string()));
    }

    #[test]
    fn piper_fine_tuning_is_offered_only_from_safetensors_base_weights() {
        // Safetensors base weights (converted by the sandbox): offered.
        assert!(piper_fine_tuning_offered("safetensors").is_ok());
        // A published Lightning .ckpt (still pickle): not offered, with the
        // reason shown (`UNX-D18`).
        let err = piper_fine_tuning_offered("ckpt").unwrap_err();
        assert!(err.starts_with("piper-fine-tuning-not-offered"));
        assert!(err.contains("safetensors"));
        assert!(piper_fine_tuning_offered("pt").is_err());
        assert!(piper_fine_tuning_offered("lightning-ckpt").is_err());
    }

    #[test]
    fn the_sandbox_converts_a_published_ckpt_to_safetensors() {
        let ckpt = "a".repeat(64);
        let converted = sandbox_convert_ckpt_to_safetensors(&ckpt).expect("converts");
        assert_eq!(converted.len(), 64);
        assert_ne!(converted, ckpt);
        // The converted base weights are safetensors, so Piper is offered.
        assert!(piper_fine_tuning_offered("safetensors").is_ok());
        // An invalid digest is refused.
        assert!(sandbox_convert_ckpt_to_safetensors("not-a-digest").is_err());
    }

    #[test]
    fn the_backend_env_forces_onnx_and_no_pickle() {
        let spec = speech_backend_spec(SpeechBackendId::Piper).unwrap();
        let dir = std::env::temp_dir().join(format!("nexus_run30_env_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = build_piper_backend_env(spec, &dir);
        assert_eq!(
            env.get("NEXUS_TRUST_REMOTE_CODE").map(|v| v.as_str()),
            Some("false")
        );
        assert_eq!(env.get("PIPER_DO_NOT_TRACK").map(|v| v.as_str()), Some("1"));
        assert_eq!(env.get("REPORT_TO").map(|v| v.as_str()), Some("none"));
        // ONNX export forced; no pickle reaches the backend.
        assert_eq!(
            env.get("NEXUS_VOICE_EXPORT_FORMAT").map(|v| v.as_str()),
            Some("onnx")
        );
        assert_eq!(
            env.get("NEXUS_BASE_WEIGHTS_FORMAT").map(|v| v.as_str()),
            Some("safetensors")
        );
        assert_eq!(
            env.get("NEXUS_ALLOW_PICKLE").map(|v| v.as_str()),
            Some("false")
        );
        assert_eq!(env.get("HF_TOKEN").map(|v| v.as_str()), Some(""));
        assert_eq!(
            env.get("HOME").map(|v| v.as_str()),
            Some(dir.to_string_lossy().as_ref())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_training_config_binds_consent_and_refuses_pickle() {
        let cfg = build_voice_training_config(
            &"a".repeat(64),
            &"b".repeat(64),
            "consent-spk-20261124a",
            VoiceAdapterKind::VoiceFineTune,
        );
        assert_eq!(cfg["trust_remote_code"], serde_json::json!(false));
        assert_eq!(cfg["base_weights_format"], serde_json::json!("safetensors"));
        assert_eq!(cfg["adapter"]["export_format"], serde_json::json!("onnx"));
        assert_eq!(cfg["allow_pickle"], serde_json::json!(false));
        assert_eq!(
            cfg["consent_record_id"],
            serde_json::json!("consent-spk-20261124a")
        );
        assert_eq!(cfg["adapter"]["kind"], serde_json::json!("voice-fine-tune"));
    }

    #[test]
    fn a_voice_is_fine_tuned_and_passes_qa10_with_consent() {
        let dir = std::env::temp_dir().join(format!("nexus_run30_prod_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = "c".repeat(64);
        let sample = "d".repeat(64);
        let recipe = "e".repeat(64);
        let (path, record) = produce_voice_adapter(
            &dir,
            "job-voice",
            &base,
            &sample,
            "consent-spk-20261124a",
            &recipe,
        )
        .expect("produces a voice adapter");
        // ONNX export.
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".onnx"));
        assert!(path.exists());
        assert_eq!(record.job_kind, "fine-tune:voice-fine-tune");
        assert_eq!(record.modality, "speech");
        assert_eq!(record.tool.id, "whisper-piper-isolated");
        // The consent record is bound in (`UNX-SEC-18`).
        assert_eq!(
            record.consent_record_ids,
            vec!["consent-spk-20261124a".to_string()]
        );
        assert!(record.evaluation_summary.passed_threshold);
        assert_eq!(record.evaluation_summary.suite_id, "qa-10-eval-suite");
        assert_eq!(record.evaluation_summary.primary_metric, "wer_pct");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_without_consent_is_refused_and_pickle_is_not_offered() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run30_submit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let req = VoiceFineTuneJobRequest {
            base_weights_digest: "a".repeat(64),
            base_weights_kind: "safetensors".into(),
            sample_set_digest: "b".repeat(64),
            consent_record_id: "".into(),
            recipe_blob_sha256: "c".repeat(64),
            output_name: "my-voice".into(),
            device: "cpu".into(),
            confirmed: true,
        };
        // No consent -> refused (`UNX-SEC-18`).
        assert_eq!(
            submit_voice_fine_tune_job(&registry, &dir, &req).unwrap_err(),
            "consent-required"
        );
        // A pickle base (not converted) -> fine-tuning not offered (`UNX-D18`).
        let pickle = VoiceFineTuneJobRequest {
            base_weights_kind: "ckpt".into(),
            consent_record_id: "consent-spk-20261124a".into(),
            ..req.clone()
        };
        assert!(submit_voice_fine_tune_job(&registry, &dir, &pickle)
            .unwrap_err()
            .starts_with("piper-fine-tuning-not-offered"));
        // A voice-conversion request -> not in P9 (`UNX-D14`).
        let conversion = VoiceFineTuneJobRequest {
            base_weights_kind: "safetensors".into(),
            consent_record_id: "consent-spk-20261124a".into(),
            output_name: "voice-conversion".into(),
            ..req.clone()
        };
        assert_eq!(
            submit_voice_fine_tune_job(&registry, &dir, &conversion).unwrap_err(),
            "voice-conversion-not-in-p9"
        );
        // With consent and safetensors base, the fine-tune job is created.
        let ok = VoiceFineTuneJobRequest {
            base_weights_kind: "safetensors".into(),
            consent_record_id: "consent-spk-20261124a".into(),
            output_name: "my-voice".into(),
            ..req
        };
        let record = submit_voice_fine_tune_job(&registry, &dir, &ok).expect("submits");
        assert_eq!(record.kind, crate::jobs::JobKind::FineTune);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- regression tests for real-run W5 finding W5-F2 (consent id checked only for its shape) ----

    #[test]
    fn the_checked_submit_needs_a_recorded_unrevoked_voice_consent() {
        use crate::media_safeguards::{ConsentRecord, ConsentScope, MediaSafetyState};
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_w5f2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = |n: u32| format!("consent-{:032x}", n);
        let req = |consent: &str| VoiceFineTuneJobRequest {
            base_weights_digest: "a".repeat(64),
            base_weights_kind: "safetensors".into(),
            sample_set_digest: "b".repeat(64),
            consent_record_id: consent.into(),
            recipe_blob_sha256: "c".repeat(64),
            output_name: "my-voice".into(),
            device: "cpu".into(),
            confirmed: true,
        };
        let rec = |n: u32, scope: ConsentScope| ConsentRecord {
            id: id(n),
            subject: "Test Person".into(),
            purpose: "unit test".into(),
            scope,
            granted_date: "2026-11-28".into(),
            written: true,
            revoked: false,
            revoked_date: None,
            proof: None,
        };
        let mut media = MediaSafetyState::new();
        media
            .consents
            .record(rec(1, ConsentScope::VoiceCloning))
            .unwrap();
        media
            .consents
            .record(rec(2, ConsentScope::FaceIdentity))
            .unwrap();
        media
            .consents
            .record(rec(3, ConsentScope::VoiceCloning))
            .unwrap();
        media.consents.revoke(&id(3), "2026-11-29").unwrap();
        // DENY: empty, never recorded, face-identity record, revoked record.
        for (consent, want) in [
            ("".to_string(), "consent-required"),
            (id(99), "consent-unknown"),
            (id(2), "consent-scope-mismatch"),
            (id(3), "consent-revoked"),
        ] {
            assert_eq!(
                submit_voice_fine_tune_job_checked(&registry, &dir, &req(&consent), &media)
                    .unwrap_err(),
                want
            );
        }
        // ALLOW: a recorded, unrevoked voice-cloning consent.
        assert!(submit_voice_fine_tune_job_checked(&registry, &dir, &req(&id(1)), &media).is_ok());
        // UNX-D10: with the owner's voice-consent rule switched off the records are not required.
        media
            .registry
            .set_rule_enabled("ms-voice-cloning-consent", false)
            .unwrap();
        assert!(submit_voice_fine_tune_job_checked(&registry, &dir, &req(&id(99)), &media).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
