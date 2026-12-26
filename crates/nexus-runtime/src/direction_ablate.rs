// =============================================================================
// File: crates/nexus-runtime/src/direction_ablate.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: Section A-5a / ABLT-01 — format-agnostic closed-form orthogonal
//          direction projection ("abliteration", Arditi et al. 2024) math core
//          for creating clearly labeled local model variants across .nexus,
//          .nxm, .safetensors, and .gguf tensor matrices.
// Safety & Legal Invariants:
//   - NEVER modifies or disables the locked immutable child-safety core
//     (`NTI-154`), runtime hard-safety filters, sandboxes, or approval gates.
//   - Pure tensor math on caller-owned buffers; callers MUST write outputs to a
//     new variant path (never overwrite source weights) and emit provenance via
//     `modification_record.rs` (source SHA-256, layer range, alpha, licence).
//   - CWE-20 / CWE-754: rejects non-finite inputs, zero-norm directions, shape
//     mismatches, and out-of-range strengths; reports residual alignment & drift.
// Dependencies: Rust standard library only.
// =============================================================================

//! Closed-form orthogonal direction projection for local open-weight model variants (`ABLT-01`).

use crate::modification_record::{build_modification_record, ModificationKind, ModificationRecord};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum projection scaling factor allowed (`1.0` = exact orthogonal removal).
pub const MAX_PROJECTION_STRENGTH: f32 = 1.5;

/// Which axis of a row-major `[rows, cols]` matrix writes into the residual stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectionAxis {
    /// Residual stream corresponds to `rows` (typical output-writer matrices like `o_proj`, `down_proj` stored `[out, in]`).
    OutputRows,
    /// Residual stream corresponds to `cols` (transposed layout `[in, out]`).
    InputCols,
}

/// Summary diagnostics emitted after projecting out a unit direction.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProjectionStats {
    /// Maximum `|dot|` along the removed direction before projection.
    pub max_align_before: f32,
    /// Maximum `|dot|` along the removed direction after projection.
    pub max_align_after: f32,
    /// Maximum absolute weight delta across all modified elements.
    pub max_abs_delta: f32,
    /// Mean absolute weight delta across all modified elements.
    pub mean_abs_delta: f32,
}

/// Validation failure returned by direction computation or projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AblateError {
    EmptyInput,
    ShapeMismatch,
    NonFinite,
    ZeroDirection,
    InvalidStrength,
    UnnormalizedDirection,
}

impl fmt::Display for AblateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "input activation or weight slice is empty"),
            Self::ShapeMismatch => write!(f, "dimension mismatch between tensors and direction"),
            Self::NonFinite => write!(f, "non-finite floating-point value refused"),
            Self::ZeroDirection => write!(f, "contrast direction has near-zero norm"),
            Self::InvalidStrength => write!(f, "projection strength must be finite in [0.0, 1.5]"),
            Self::UnnormalizedDirection => write!(f, "direction vector must be unit normalized"),
        }
    }
}

impl std::error::Error for AblateError {}

/// Computes the unit-normalized mean-difference vector `normalize(mean(pos) - mean(neg))`.
///
/// Both slices must hold one or more contiguous vectors of length `dim`.
pub fn compute_unit_direction(
    positive_acts: &[f32],
    negative_acts: &[f32],
    dim: usize,
) -> Result<Vec<f32>, AblateError> {
    if dim == 0 || positive_acts.is_empty() || negative_acts.is_empty() {
        return Err(AblateError::EmptyInput);
    }
    if !positive_acts.len().is_multiple_of(dim) || !negative_acts.len().is_multiple_of(dim) {
        return Err(AblateError::ShapeMismatch);
    }
    if positive_acts.iter().any(|v| !v.is_finite()) || negative_acts.iter().any(|v| !v.is_finite())
    {
        return Err(AblateError::NonFinite);
    }
    let n_pos = (positive_acts.len() / dim) as f64;
    let n_neg = (negative_acts.len() / dim) as f64;
    let mut diff = vec![0.0f64; dim];
    for row in positive_acts.chunks_exact(dim) {
        for (d, &v) in diff.iter_mut().zip(row) {
            *d += (v as f64) / n_pos;
        }
    }
    for row in negative_acts.chunks_exact(dim) {
        for (d, &v) in diff.iter_mut().zip(row) {
            *d -= (v as f64) / n_neg;
        }
    }
    let norm = diff.iter().map(|v| v * v).sum::<f64>().sqrt();
    if !norm.is_finite() || norm < 1e-8 {
        return Err(AblateError::ZeroDirection);
    }
    Ok(diff.into_iter().map(|v| (v / norm) as f32).collect())
}

/// Projects `unit_dir` out of a row-major `[rows, cols]` weight matrix in place:
/// - `OutputRows`: for each column `c`, removes `strength * dot(W[:, c], r) * r`.
/// - `InputCols`: for each row `r_idx`, removes `strength * dot(W[r_idx, :], r) * r`.
///
/// When `preserve_norm` is true, each modified vector is rescaled back to its pre-projection
/// L2 norm so overall layer gain remains stable (skipping near-zero vectors).
pub fn project_out_direction(
    weights: &mut [f32],
    rows: usize,
    cols: usize,
    unit_dir: &[f32],
    strength: f32,
    axis: ProjectionAxis,
    preserve_norm: bool,
) -> Result<ProjectionStats, AblateError> {
    if rows == 0 || cols == 0 || unit_dir.is_empty() {
        return Err(AblateError::EmptyInput);
    }
    let expected = rows.checked_mul(cols).ok_or(AblateError::ShapeMismatch)?;
    if weights.len() != expected {
        return Err(AblateError::ShapeMismatch);
    }
    let dir_dim = match axis {
        ProjectionAxis::OutputRows => rows,
        ProjectionAxis::InputCols => cols,
    };
    if unit_dir.len() != dir_dim {
        return Err(AblateError::ShapeMismatch);
    }
    if !strength.is_finite() || !(0.0..=MAX_PROJECTION_STRENGTH).contains(&strength) {
        return Err(AblateError::InvalidStrength);
    }
    if weights.iter().any(|v| !v.is_finite()) || unit_dir.iter().any(|v| !v.is_finite()) {
        return Err(AblateError::NonFinite);
    }
    let dir_norm = unit_dir
        .iter()
        .map(|&v| (v as f64) * (v as f64))
        .sum::<f64>()
        .sqrt();
    if (dir_norm - 1.0).abs() > 1e-3 {
        return Err(AblateError::UnnormalizedDirection);
    }

    let mut max_align_before = 0.0f32;
    let mut max_align_after = 0.0f32;
    let mut max_abs_delta = 0.0f32;
    let mut sum_abs_delta = 0.0f64;
    let alpha = strength as f64;

    match axis {
        ProjectionAxis::InputCols => {
            for row in weights.chunks_exact_mut(cols) {
                let norm_before = row
                    .iter()
                    .map(|&v| (v as f64) * (v as f64))
                    .sum::<f64>()
                    .sqrt();
                let dot = row
                    .iter()
                    .zip(unit_dir)
                    .map(|(&w, &r)| (w as f64) * (r as f64))
                    .sum::<f64>();
                max_align_before = max_align_before.max(dot.abs() as f32);
                let orig: Vec<f32> = row.to_vec();
                for (w, &r) in row.iter_mut().zip(unit_dir) {
                    *w = (*w as f64 - alpha * dot * (r as f64)) as f32;
                }
                if preserve_norm && norm_before > 1e-8 {
                    let norm_after = row
                        .iter()
                        .map(|&v| (v as f64) * (v as f64))
                        .sum::<f64>()
                        .sqrt();
                    if norm_after > 1e-8 {
                        let scale = norm_before / norm_after;
                        for w in row.iter_mut() {
                            *w = (*w as f64 * scale) as f32;
                        }
                    }
                }
                let dot_after = row
                    .iter()
                    .zip(unit_dir)
                    .map(|(&w, &r)| (w as f64) * (r as f64))
                    .sum::<f64>();
                max_align_after = max_align_after.max(dot_after.abs() as f32);
                for (old, &new) in orig.into_iter().zip(row.iter()) {
                    let d = (new - old).abs();
                    max_abs_delta = max_abs_delta.max(d);
                    sum_abs_delta += d as f64;
                }
            }
        }
        ProjectionAxis::OutputRows => {
            for c in 0..cols {
                let mut norm_sq_before = 0.0f64;
                let mut dot = 0.0f64;
                for (r_idx, &u) in unit_dir.iter().enumerate() {
                    let w = weights[r_idx * cols + c] as f64;
                    norm_sq_before += w * w;
                    dot += w * (u as f64);
                }
                let norm_before = norm_sq_before.sqrt();
                max_align_before = max_align_before.max(dot.abs() as f32);
                let mut norm_sq_after = 0.0f64;
                let mut updated = vec![0.0f32; rows];
                for (r_idx, &u) in unit_dir.iter().enumerate() {
                    let nv = (weights[r_idx * cols + c] as f64 - alpha * dot * (u as f64)) as f32;
                    updated[r_idx] = nv;
                    norm_sq_after += (nv as f64) * (nv as f64);
                }
                if preserve_norm && norm_before > 1e-8 {
                    let norm_after = norm_sq_after.sqrt();
                    if norm_after > 1e-8 {
                        let scale = norm_before / norm_after;
                        for nv in &mut updated {
                            *nv = (*nv as f64 * scale) as f32;
                        }
                    }
                }
                let mut dot_after = 0.0f64;
                for (r_idx, &nv) in updated.iter().enumerate() {
                    let old = weights[r_idx * cols + c];
                    weights[r_idx * cols + c] = nv;
                    dot_after += (nv as f64) * (unit_dir[r_idx] as f64);
                    let d = (nv - old).abs();
                    max_abs_delta = max_abs_delta.max(d);
                    sum_abs_delta += d as f64;
                }
                max_align_after = max_align_after.max(dot_after.abs() as f32);
            }
        }
    }

    if weights.iter().any(|v| !v.is_finite()) {
        return Err(AblateError::NonFinite);
    }

    Ok(ProjectionStats {
        max_align_before,
        max_align_after,
        max_abs_delta,
        mean_abs_delta: (sum_abs_delta / expected as f64) as f32,
    })
}

/// Provenance envelope written alongside any locally produced direction-projected variant (`ABLT-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AblationProvenance {
    pub record: ModificationRecord,
    pub layer_start: usize,
    pub layer_end: usize,
    pub strength: f32,
    pub axis: ProjectionAxis,
    pub preserve_norm: bool,
    pub source_license: String,
    /// Always `true`: direction projection never modifies the immutable `NTI-154` safety core.
    pub nti154_core_intact: bool,
    pub stats: ProjectionStats,
}

/// Constructs and validates an [`AblationProvenance`] record for a newly written variant.
#[allow(clippy::too_many_arguments)]
pub fn build_ablation_provenance(
    output_digest: &str,
    base_digest: &str,
    contrast_dataset_digest: &str,
    layer_start: usize,
    layer_end: usize,
    strength: f32,
    axis: ProjectionAxis,
    preserve_norm: bool,
    source_license: &str,
    stats: ProjectionStats,
    tool_version: &str,
) -> Result<AblationProvenance, String> {
    if layer_start >= layer_end {
        return Err("ablation-layer-range-invalid".into());
    }
    if !strength.is_finite() || !(0.0..=MAX_PROJECTION_STRENGTH).contains(&strength) {
        return Err("ablation-strength-invalid".into());
    }
    if output_digest == base_digest {
        return Err("ablation-must-not-overwrite-source-digest".into());
    }
    if source_license.trim().is_empty() {
        return Err("ablation-source-license-required".into());
    }
    let record = build_modification_record(
        output_digest,
        ModificationKind::FineTune,
        base_digest,
        &[contrast_dataset_digest.to_string()],
        "nexus-direction-ablate",
        tool_version,
    )?;
    Ok(AblationProvenance {
        record,
        layer_start,
        layer_end,
        strength,
        axis,
        preserve_norm,
        source_license: source_license.trim().to_string(),
        nti154_core_intact: true,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orthogonal_projection_removes_target_and_preserves_orthogonal_axis() {
        let pos = [1.0f32, 0.2, 0.0, 3.0, 0.2, 0.0];
        let neg = [0.0f32, 0.2, 0.0, 0.0, 0.2, 0.0];
        let dir = compute_unit_direction(&pos, &neg, 3).unwrap();
        assert!((dir[0] - 1.0).abs() < 1e-6 && dir[1].abs() < 1e-6 && dir[2].abs() < 1e-6);

        let mut w = vec![2.5f32, -1.0, 0.75, -4.0, 3.0, 1.25];
        let before = w.clone();
        let st = project_out_direction(&mut w, 2, 3, &dir, 1.0, ProjectionAxis::InputCols, false)
            .unwrap();
        assert!(st.max_align_before > 3.9);
        assert!(st.max_align_after < 1e-6);
        assert!((w[1] - before[1]).abs() < 1e-6);
        assert!((w[2] - before[2]).abs() < 1e-6);
        assert!((w[4] - before[4]).abs() < 1e-6);
        assert!((w[5] - before[5]).abs() < 1e-6);
    }

    #[test]
    fn output_rows_partial_strength_and_norm_preserve() {
        let dir = [0.6f32, 0.8];
        let mut w_half = vec![1.0f32, 2.0, 3.0, 4.0];
        let st_half = project_out_direction(
            &mut w_half,
            2,
            2,
            &dir,
            0.5,
            ProjectionAxis::OutputRows,
            false,
        )
        .unwrap();
        assert!((st_half.max_align_after - 0.5 * st_half.max_align_before).abs() < 1e-5);

        let mut w_norm = vec![1.0f32, 0.0, 2.0, 1.0];
        let col0_before = (w_norm[0] * w_norm[0] + w_norm[2] * w_norm[2]).sqrt();
        project_out_direction(
            &mut w_norm,
            2,
            2,
            &dir,
            1.0,
            ProjectionAxis::OutputRows,
            true,
        )
        .unwrap();
        let col0_after = (w_norm[0] * w_norm[0] + w_norm[2] * w_norm[2]).sqrt();
        assert!((col0_after - col0_before).abs() < 1e-5);
    }

    #[test]
    fn refuses_bad_inputs() {
        assert_eq!(
            compute_unit_direction(&[1.0, 1.0], &[1.0, 1.0], 2),
            Err(AblateError::ZeroDirection)
        );
        assert_eq!(
            compute_unit_direction(&[f32::NAN], &[0.0], 1),
            Err(AblateError::NonFinite)
        );
        let mut w = [1.0f32, 2.0, 3.0, 4.0];
        assert_eq!(
            project_out_direction(
                &mut w,
                2,
                2,
                &[2.0, 0.0],
                1.0,
                ProjectionAxis::InputCols,
                false
            ),
            Err(AblateError::UnnormalizedDirection)
        );
        assert_eq!(
            project_out_direction(
                &mut w,
                2,
                2,
                &[1.0, 0.0],
                2.0,
                ProjectionAxis::InputCols,
                false
            ),
            Err(AblateError::InvalidStrength)
        );
    }

    #[test]
    fn ablation_provenance_records_digests_and_intact_core() {
        let base = "a".repeat(64);
        let out = "b".repeat(64);
        let ds = "c".repeat(64);
        let stats = ProjectionStats {
            max_align_before: 1.0,
            max_align_after: 0.0,
            max_abs_delta: 0.2,
            mean_abs_delta: 0.1,
        };
        let prov = build_ablation_provenance(
            &out,
            &base,
            &ds,
            4,
            16,
            1.0,
            ProjectionAxis::OutputRows,
            true,
            "Apache-2.0",
            stats,
            "0.1.0",
        )
        .unwrap();
        assert!(prov.nti154_core_intact);
        assert_eq!(prov.record.tool_id, "nexus-direction-ablate");
        assert!(build_ablation_provenance(
            &base,
            &base,
            &ds,
            4,
            16,
            1.0,
            ProjectionAxis::OutputRows,
            true,
            "Apache-2.0",
            stats,
            "0.1.0",
        )
        .is_err());
    }
}
