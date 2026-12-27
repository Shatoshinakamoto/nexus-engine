//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/ablation_adapter.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: Section A-5 / ABLT-03 — format-agnostic model-variant adapter specs,
//          re-quantization loss warnings, sandboxed fd-only boundary metadata,
//          and bounded collection of activation rows a caller hands in (`ActivationCapture`)
//          for `direction_ablate::compute_unit_direction`. The engine hands in none.
// Safety & Legal Invariants:
//   - NEVER modifies or disables the locked immutable child-safety core (`NTI-154`).
//   - Refuses in-place overwrite of the source model path (must write a new variant).
//   - Bounds captured samples and hidden dimension (`CWE-400`) and rejects non-finite
//     values (`CWE-20`, `CWE-754`).
// Dependencies: `direction_ablate`, `serde`.
// =============================================================================

//! Format adapters, re-quantization warnings, and bounded activation capture for `ABLT-03`.

use crate::direction_ablate::{compute_unit_direction, AblateError};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Maximum activation samples accepted per polarity (`positive` / `negative`) (`CWE-400`).
pub const MAX_CAPTURE_SAMPLES: usize = 4096;
/// Maximum hidden dimension accepted per residual-stream vector (`CWE-400`).
pub const MAX_CAPTURE_DIM: usize = 32_768;

/// Supported local model file formats and runtimes (`ABLT-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VariantFormat {
    Gguf,
    Safetensors,
    Nexus,
    Nxm,
    Dbrt,
    Nxdbm,
    Ollama,
    LmStudio,
}

/// Capabilities and safety notices for converting a given model format into a new variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatAdapterSpec {
    pub format: VariantFormat,
    /// Requires dequantize -> project -> re-quantize (precision drift expected).
    pub requires_requantization: bool,
    /// True when the source container is typically read via an isolated converter process.
    pub sandboxed_fd_only: bool,
    /// Warning displayed in Workshop before generating the new variant.
    pub precision_warning: Option<String>,
    /// Default output extension for the newly created variant file.
    pub variant_extension: String,
    /// Immutable child-safety core remains intact on all generated variants.
    pub nti154_core_intact: bool,
}

/// Returns the verified adapter specification and precision warnings for `format`.
pub fn format_adapter_spec(format: VariantFormat) -> FormatAdapterSpec {
    let (requires_requantization, sandboxed_fd_only, warning, ext) = match format {
        VariantFormat::Safetensors => (false, false, None, "safetensors"),
        VariantFormat::Nexus => (
            false,
            false,
            Some("Quantized layers inside .nexus may show minor perplexity drift.".into()),
            "nexus",
        ),
        VariantFormat::Gguf => (
            true,
            false,
            Some(
                "GGUF integer blocks require dequantize -> project -> re-quantize; expect small perplexity drift."
                    .into(),
            ),
            "gguf",
        ),
        VariantFormat::Nxm => (
            true,
            false,
            Some(".nxm v2 packs mixed-precision shards; re-packing regenerates shard checksums.".into()),
            "nxm",
        ),
        VariantFormat::Dbrt => (
            true,
            true,
            Some(".dbrt converts through the isolated fd-only boundary before projection.".into()),
            "dbrt",
        ),
        VariantFormat::Nxdbm => (
            true,
            true,
            Some(".nxdbm (nxdb-model-v1) re-indexes packed tensors into a new database-model file.".into()),
            "nxdbm",
        ),
        VariantFormat::Ollama => (
            true,
            false,
            Some("Ollama blobs are imported as read-only GGUF inputs; output is written to a new variant file.".into()),
            "gguf",
        ),
        VariantFormat::LmStudio => (
            true,
            false,
            Some("LM Studio local weights are read-only inputs; re-quantization warnings apply to GGUF blobs.".into()),
            "gguf",
        ),
    };
    FormatAdapterSpec {
        format,
        requires_requantization,
        sandboxed_fd_only,
        precision_warning: warning,
        variant_extension: ext.into(),
        nti154_core_intact: true,
    }
}

/// Rejects empty paths, traversal (`..`), or in-place overwrites of `source_path`.
pub fn validate_variant_output_path(source_path: &str, output_path: &str) -> Result<(), String> {
    let src = source_path.trim();
    let dst = output_path.trim();
    if src.is_empty() || dst.is_empty() {
        return Err("source and output paths are required".into());
    }
    if src.contains('\0') || dst.contains('\0') {
        return Err("paths must not contain NUL bytes".into());
    }
    if dst.contains("..") || src.contains("..") {
        return Err("path traversal ('..') is refused".into());
    }
    if Path::new(src) == Path::new(dst) {
        return Err(
            "in-place overwrite of source model is refused; pick a new variant path".into(),
        );
    }
    Ok(())
}

/// Bounded residual-stream activation accumulator for contrast direction extraction (`ABLT-03`).
#[derive(Debug, Clone)]
pub struct ActivationCapture {
    dim: usize,
    positive: Vec<f32>,
    negative: Vec<f32>,
    pos_count: usize,
    neg_count: usize,
}

impl ActivationCapture {
    /// Creates an empty accumulator with validated hidden dimension `1..=MAX_CAPTURE_DIM`.
    pub fn new(dim: usize) -> Result<Self, AblateError> {
        if dim == 0 || dim > MAX_CAPTURE_DIM {
            return Err(AblateError::ShapeMismatch);
        }
        Ok(Self {
            dim,
            positive: Vec::new(),
            negative: Vec::new(),
            pos_count: 0,
            neg_count: 0,
        })
    }

    /// Records one residual-stream activation vector into the positive or negative contrast set.
    pub fn record(&mut self, positive: bool, vec: &[f32]) -> Result<(), AblateError> {
        if vec.len() != self.dim {
            return Err(AblateError::ShapeMismatch);
        }
        if vec.iter().any(|v| !v.is_finite()) {
            return Err(AblateError::NonFinite);
        }
        if positive {
            if self.pos_count >= MAX_CAPTURE_SAMPLES {
                return Err(AblateError::InvalidStrength);
            }
            self.positive.extend_from_slice(vec);
            self.pos_count += 1;
        } else {
            if self.neg_count >= MAX_CAPTURE_SAMPLES {
                return Err(AblateError::InvalidStrength);
            }
            self.negative.extend_from_slice(vec);
            self.neg_count += 1;
        }
        Ok(())
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.pos_count, self.neg_count)
    }

    /// Finalizes the unit-normalized contrast direction using `direction_ablate::compute_unit_direction`.
    pub fn finalize_direction(&self) -> Result<Vec<f32>, AblateError> {
        compute_unit_direction(&self.positive, &self.negative, self.dim)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_specs_preserve_safety_core_and_warn_on_quantized_formats() {
        let st = format_adapter_spec(VariantFormat::Safetensors);
        assert!(!st.requires_requantization);
        assert!(st.precision_warning.is_none());
        assert!(st.nti154_core_intact);

        for fmt in [
            VariantFormat::Gguf,
            VariantFormat::Nxm,
            VariantFormat::Dbrt,
            VariantFormat::Nxdbm,
            VariantFormat::Ollama,
            VariantFormat::LmStudio,
        ] {
            let spec = format_adapter_spec(fmt);
            assert!(spec.requires_requantization);
            assert!(spec.precision_warning.is_some());
            assert!(spec.nti154_core_intact);
        }
        assert!(format_adapter_spec(VariantFormat::Dbrt).sandboxed_fd_only);
        assert!(format_adapter_spec(VariantFormat::Nxdbm).sandboxed_fd_only);
    }

    #[test]
    fn output_path_refuses_overwrite_and_traversal() {
        assert!(validate_variant_output_path("/models/a.gguf", "/models/a.gguf").is_err());
        assert!(validate_variant_output_path("/models/a.gguf", "/models/../b.gguf").is_err());
        assert!(
            validate_variant_output_path("/models/a.gguf", "/models/a-variant.gguf\0").is_err()
        );
        assert!(validate_variant_output_path("/models/a.gguf", "/models/a-variant.gguf").is_ok());
    }

    #[test]
    fn activation_capture_computes_unit_direction_and_rejects_bad_vectors() {
        assert!(ActivationCapture::new(0).is_err());
        assert!(ActivationCapture::new(MAX_CAPTURE_DIM + 1).is_err());

        let mut cap = ActivationCapture::new(3).unwrap();
        assert!(cap.record(true, &[1.0, 2.0]).is_err());
        assert!(cap.record(true, &[f32::NAN, 0.0, 0.0]).is_err());
        cap.record(true, &[3.0, 0.0, 0.0]).unwrap();
        cap.record(true, &[5.0, 0.0, 0.0]).unwrap();
        cap.record(false, &[0.0, 0.0, 0.0]).unwrap();
        assert_eq!(cap.counts(), (2, 1));

        let dir = cap.finalize_direction().unwrap();
        assert!((dir[0] - 1.0).abs() < 1e-6);
        assert!(dir[1].abs() < 1e-6 && dir[2].abs() < 1e-6);
    }
}
