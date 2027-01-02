// =============================================================================
// File: crates/nexus-runtime/src/umfs_v1.rs
// Purpose: NEXUS-UMFS-v1 detached model-format integrity & safety sidecar
//          validator (prevents zero-tail truncation, pickle exploits,
//          undisclosed abliteration, missing super-weight checks, and broken
//          license attribution across GGUF, safetensors, MLX, FP4, NEXUS-S2).
// Security controls (CWE-20, CWE-345, CWE-494, CWE-502; NIST SI-7/SA-11/SC-12;
//   OWASP ASVS L2 V5.1/V14.2).
// =============================================================================

//! `NEXUS-UMFS-v1` detached model-format manifest validator.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const UMFS_SCHEMA_V1: &str = "nexus.umfs.v1";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UmfsModificationReceipt {
    pub kind: String,
    #[serde(default)]
    pub refusal_rate_bps: u32,
    #[serde(default)]
    pub kl_divergence_milli: u32,
    #[serde(default)]
    pub tool_version: String,
    #[serde(default)]
    pub super_weights_preserved: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UmfsLoopedCalibration {
    #[serde(default)]
    pub unrolled_loop_passes: u32,
    #[serde(default)]
    pub maker_run_benchmark_only: bool,
    #[serde(default)]
    pub conditional_factual_precision_bps: u32,
    #[serde(default)]
    pub closed_runtime_license: bool,
    #[serde(default)]
    pub custom_python_plugin_required: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UmfsManifest {
    pub schema: String,
    pub model_id: String,
    pub file_sha256: String,
    pub chunk_merkle_root: String,
    pub tail_4k_nonzero: bool,
    pub output_norm_check_ok: bool,
    pub serialization_safety: String,
    pub license_spdx: String,
    #[serde(default)]
    pub commercial_ok: bool,
    #[serde(default)]
    pub required_notices: Vec<String>,
    pub modification_receipt: UmfsModificationReceipt,
    #[serde(default)]
    pub looped_calibration: Option<UmfsLoopedCalibration>,
}

#[derive(Debug, Error)]
pub enum UmfsError {
    #[error("{0}")]
    Invalid(&'static str),
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_umfs_manifest(m: &UmfsManifest) -> Result<(), UmfsError> {
    if m.schema != UMFS_SCHEMA_V1 {
        return Err(UmfsError::Invalid("schema must be 'nexus.umfs.v1'"));
    }
    if m.model_id.trim().is_empty() {
        return Err(UmfsError::Invalid("model_id required"));
    }
    if !is_hex64(&m.file_sha256) || !is_hex64(&m.chunk_merkle_root) {
        return Err(UmfsError::Invalid(
            "file_sha256 and chunk_merkle_root must be lowercase 64-hex SHA-256",
        ));
    }
    if !m.tail_4k_nonzero {
        return Err(UmfsError::Invalid(
            "tail_4k_nonzero=false: truncated or zero-tail corrupted model rejected",
        ));
    }
    if !m.output_norm_check_ok {
        return Err(UmfsError::Invalid(
            "output_norm_check_ok=false: zeroed/corrupted output norm rejected",
        ));
    }
    if m.serialization_safety != "tensors_only_no_pickle" {
        return Err(UmfsError::Invalid(
            "unsafe serialization format rejected; tensors_only_no_pickle required (CWE-502)",
        ));
    }
    if m.license_spdx.trim().is_empty() {
        return Err(UmfsError::Invalid("license_spdx required"));
    }
    let kind = m.modification_receipt.kind.as_str();
    if !matches!(
        kind,
        "none" | "abliterated_heretic" | "abliterated_native" | "lora" | "merged" | "quantized"
    ) {
        return Err(UmfsError::Invalid("invalid modification_receipt.kind"));
    }
    if m.modification_receipt.refusal_rate_bps > 10_000 {
        return Err(UmfsError::Invalid("refusal_rate_bps must be <= 10000"));
    }
    if m.modification_receipt.kl_divergence_milli > 1_000_000 {
        return Err(UmfsError::Invalid("kl_divergence_milli out of bounds"));
    }
    if kind != "none" && !m.modification_receipt.super_weights_preserved {
        return Err(UmfsError::Invalid(
            "modified models must attest super_weights_preserved=true",
        ));
    }
    if let Some(cal) = &m.looped_calibration {
        if cal.custom_python_plugin_required {
            return Err(UmfsError::Invalid(
                "custom_python_plugin_required=true rejected (CWE-94); prefer verified GGUF/tensors",
            ));
        }
        if cal.conditional_factual_precision_bps > 10_000 {
            return Err(UmfsError::Invalid(
                "conditional_factual_precision_bps must be <= 10000",
            ));
        }
    }
    Ok(())
}

/// Emits non-fatal UI warnings for optional `looped_calibration` metadata (`NXH-W9-04`).
#[must_use]
pub fn summarize_umfs_warnings(m: &UmfsManifest) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    let Some(cal) = &m.looped_calibration else {
        return warnings;
    };
    if cal.maker_run_benchmark_only {
        warnings.push(
            "maker_run_benchmark_only: reported scores are vendor-run only; require independent eval.",
        );
    }
    if cal.closed_runtime_license {
        warnings.push(
            "closed_runtime_license: commercial runtime restrictions apply (Neutrino-2 runtime note).",
        );
    }
    if cal.unrolled_loop_passes > 1 {
        warnings.push(
            "unrolled_loop_passes > 1: isolate Dory 2.0 k-pools by loop pass count before batching.",
        );
    }
    if cal.conditional_factual_precision_bps < 8_500 {
        warnings.push(
            "conditional_factual_precision_bps < 8500: factual precision below 85.00%; verify citations.",
        );
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_manifest() -> UmfsManifest {
        let h = "a".repeat(64);
        UmfsManifest {
            schema: UMFS_SCHEMA_V1.into(),
            model_id: "gemma-3-12b-it".into(),
            file_sha256: h.clone(),
            chunk_merkle_root: h,
            tail_4k_nonzero: true,
            output_norm_check_ok: true,
            serialization_safety: "tensors_only_no_pickle".into(),
            license_spdx: "Apache-2.0".into(),
            commercial_ok: true,
            required_notices: vec!["LICENSE".into()],
            modification_receipt: UmfsModificationReceipt {
                kind: "abliterated_heretic".into(),
                refusal_rate_bps: 300,
                kl_divergence_milli: 160,
                tool_version: "heretic-1.4.0".into(),
                super_weights_preserved: true,
            },
            looped_calibration: None,
        }
    }

    #[test]
    fn enforces_integrity_no_pickle_and_super_weights() {
        let m = valid_manifest();
        assert!(validate_umfs_manifest(&m).is_ok());

        let mut bad = m.clone();
        bad.serialization_safety = "pickle".into();
        assert!(validate_umfs_manifest(&bad).is_err());

        let mut tail = m.clone();
        tail.tail_4k_nonzero = false;
        assert!(validate_umfs_manifest(&tail).is_err());

        let mut sw = m;
        sw.modification_receipt.super_weights_preserved = false;
        assert!(validate_umfs_manifest(&sw).is_err());
    }
}
