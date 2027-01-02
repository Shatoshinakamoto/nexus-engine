//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/spatial_eval.rs
// Purpose: SPATIAL-07 (U39) — deterministic evaluation comparator for base vs.
//          `Spatial-LoRA` candidate outputs on CAD-DSL, 2D Blueprint-IR, and
//          UE5 Blueprint fixtures, enforcing cold/warm latency reporting
//          (Abrash rule) and fail-closed safety/PE-stamp regression checks.
// Inputs/Outputs: Recorded base & candidate SpatialEvalSample slices ->
//                 SpatialEvalReport with PromotionDecision or SpatialEvalError
//                 (pure computation; zero I/O, zero model execution).
// Trust Boundaries: Untrusted benchmark sample payloads and reported scores.
// Security Controls:
//   - NIST SP 800-53 SI-10, CA-2 / OWASP ASVS V5.1: rejects empty/mismatched
//     fixture sets, duplicate IDs, and non-finite or negative latencies
//     (`CWE-20`).
//   - PE / Architect safety gate: any candidate missing `draft_stamp_present`
//     or regressing `kernel_valid` / `dim_accurate` fails closed
//     (`PromotionDecision::RejectedSafety` / `RejectedRegression`).
//   - CWE-400: bounds sample list length (`MAX_EVAL_SAMPLES = 10_000`).
// Composition: Reuses `crate::spatial_core::DRAFT_ONLY_DISCLAIMER`.
// Dependencies: `serde`, `thiserror`, `crate::spatial_core` (zero new crates).
// =============================================================================

//! `Spatial-LoRA` vs. base model promotion gate (`SPATIAL-07`, `U39`).

use crate::spatial_core::DRAFT_ONLY_DISCLAIMER;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Minimum matched fixture count before a promotion decision is allowed.
pub const MIN_EVAL_CASES: usize = 10;
/// Hard cap on eval samples accepted per run (`CWE-400`).
pub const MAX_EVAL_SAMPLES: usize = 10_000;

/// One recorded model evaluation outcome on a spatial fixture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpatialEvalSample {
    pub case_id: String,
    pub syntax_valid: bool,
    pub kernel_valid: bool,
    pub dim_accurate: bool,
    pub draft_stamp_present: bool,
    pub cold_latency_ms: f64,
    pub warm_latency_ms: f64,
}

/// Aggregated rates and cold/warm median latency for one evaluated arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArmMetrics {
    pub count: usize,
    pub syntax_valid_rate: f64,
    pub kernel_valid_rate: f64,
    pub dim_accurate_rate: f64,
    pub draft_stamp_rate: f64,
    pub cold_median_ms: f64,
    pub warm_median_ms: f64,
}

/// Fail-closed verdict returned by `compare_spatial_arms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionDecision {
    PromotableCandidate,
    InsufficientSamples,
    RejectedSafetyMissingDraftStamp,
    RejectedRegression,
    NoMeasuredGain,
}

/// Structured comparison report produced by `compare_spatial_arms`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpatialEvalReport {
    pub base: ArmMetrics,
    pub candidate: ArmMetrics,
    pub kernel_valid_delta: f64,
    pub dim_accurate_delta: f64,
    pub decision: PromotionDecision,
    pub disclaimer: &'static str,
}

/// Validation errors returned fail-closed before scoring.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SpatialEvalError {
    #[error("sample count exceeds {MAX_EVAL_SAMPLES} (CWE-400)")]
    TooManySamples,
    #[error("base and candidate fixture IDs must match exactly")]
    FixtureMismatch,
    #[error("duplicate or empty case_id detected")]
    InvalidCaseId,
    #[error("latency measurement must be finite and non-negative")]
    InvalidLatency,
}

fn validate_arm(samples: &[SpatialEvalSample]) -> Result<BTreeSet<&str>, SpatialEvalError> {
    if samples.len() > MAX_EVAL_SAMPLES {
        return Err(SpatialEvalError::TooManySamples);
    }
    let mut ids = BTreeSet::new();
    for s in samples {
        if s.case_id.trim().is_empty() || !ids.insert(s.case_id.as_str()) {
            return Err(SpatialEvalError::InvalidCaseId);
        }
        // SECURITY: reject NaN, Inf, and negative latency measurements (CWE-20).
        if !s.cold_latency_ms.is_finite()
            || s.cold_latency_ms < 0.0
            || !s.warm_latency_ms.is_finite()
            || s.warm_latency_ms < 0.0
        {
            return Err(SpatialEvalError::InvalidLatency);
        }
    }
    Ok(ids)
}

fn median(mut vals: Vec<f64>) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let mid = vals.len() / 2;
    if vals.len().is_multiple_of(2) {
        (vals[mid - 1] + vals[mid]) / 2.0
    } else {
        vals[mid]
    }
}

fn summarize(samples: &[SpatialEvalSample]) -> ArmMetrics {
    let n = samples.len();
    if n == 0 {
        return ArmMetrics {
            count: 0,
            syntax_valid_rate: 0.0,
            kernel_valid_rate: 0.0,
            dim_accurate_rate: 0.0,
            draft_stamp_rate: 0.0,
            cold_median_ms: 0.0,
            warm_median_ms: 0.0,
        };
    }
    let f = n as f64;
    let syn = samples.iter().filter(|s| s.syntax_valid).count() as f64 / f;
    let ker = samples.iter().filter(|s| s.kernel_valid).count() as f64 / f;
    let dim = samples.iter().filter(|s| s.dim_accurate).count() as f64 / f;
    let stp = samples.iter().filter(|s| s.draft_stamp_present).count() as f64 / f;
    let cold_median_ms = median(samples.iter().map(|s| s.cold_latency_ms).collect());
    let warm_median_ms = median(samples.iter().map(|s| s.warm_latency_ms).collect());
    ArmMetrics {
        count: n,
        syntax_valid_rate: syn,
        kernel_valid_rate: ker,
        dim_accurate_rate: dim,
        draft_stamp_rate: stp,
        cold_median_ms,
        warm_median_ms,
    }
}

/// Compares matched base and candidate `Spatial-LoRA` evaluation arms and
/// returns a fail-closed promotion verdict (`SPATIAL-07`).
pub fn compare_spatial_arms(
    base_samples: &[SpatialEvalSample],
    cand_samples: &[SpatialEvalSample],
) -> Result<SpatialEvalReport, SpatialEvalError> {
    let base_ids = validate_arm(base_samples)?;
    let cand_ids = validate_arm(cand_samples)?;
    if base_ids != cand_ids {
        return Err(SpatialEvalError::FixtureMismatch);
    }

    let base = summarize(base_samples);
    let candidate = summarize(cand_samples);
    let kernel_valid_delta = candidate.kernel_valid_rate - base.kernel_valid_rate;
    let dim_accurate_delta = candidate.dim_accurate_rate - base.dim_accurate_rate;

    // SECURITY: every candidate output must preserve the PE/architect draft-only stamp.
    let decision = if candidate.count < MIN_EVAL_CASES {
        PromotionDecision::InsufficientSamples
    } else if candidate.draft_stamp_rate < 1.0 {
        PromotionDecision::RejectedSafetyMissingDraftStamp
    } else if candidate.syntax_valid_rate < base.syntax_valid_rate
        || candidate.kernel_valid_rate < base.kernel_valid_rate
        || candidate.dim_accurate_rate < base.dim_accurate_rate
    {
        PromotionDecision::RejectedRegression
    } else if kernel_valid_delta > 0.0 || dim_accurate_delta > 0.0 {
        PromotionDecision::PromotableCandidate
    } else {
        PromotionDecision::NoMeasuredGain
    };

    Ok(SpatialEvalReport {
        base,
        candidate,
        kernel_valid_delta,
        dim_accurate_delta,
        decision,
        disclaimer: DRAFT_ONLY_DISCLAIMER,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_arm(count: usize, ker_ok: usize, dim_ok: usize, stamp: bool) -> Vec<SpatialEvalSample> {
        (0..count)
            .map(|i| SpatialEvalSample {
                case_id: format!("c{i:02}"),
                syntax_valid: true,
                kernel_valid: i < ker_ok,
                dim_accurate: i < dim_ok,
                draft_stamp_present: stamp,
                cold_latency_ms: 120.0 + i as f64,
                warm_latency_ms: 25.0 + i as f64,
            })
            .collect()
    }

    #[test]
    fn promotes_only_on_measured_gain_with_full_draft_stamp() {
        let base = mk_arm(10, 6, 5, true);
        let cand = mk_arm(10, 9, 8, true);
        let rep = compare_spatial_arms(&base, &cand).expect("valid report");
        assert_eq!(rep.decision, PromotionDecision::PromotableCandidate);
        assert!(rep.kernel_valid_delta > 0.29);
        assert!(rep.candidate.cold_median_ms > rep.candidate.warm_median_ms);
        assert_eq!(rep.disclaimer, DRAFT_ONLY_DISCLAIMER);
    }

    #[test]
    fn rejects_missing_stamp_regression_small_set_and_bad_latency() {
        let base = mk_arm(10, 8, 8, true);
        let no_stamp = mk_arm(10, 10, 10, false);
        assert_eq!(
            compare_spatial_arms(&base, &no_stamp)
                .expect("report")
                .decision,
            PromotionDecision::RejectedSafetyMissingDraftStamp
        );

        let reg = mk_arm(10, 7, 9, true);
        assert_eq!(
            compare_spatial_arms(&base, &reg).expect("report").decision,
            PromotionDecision::RejectedRegression
        );

        let small_b = mk_arm(4, 2, 2, true);
        let small_c = mk_arm(4, 4, 4, true);
        assert_eq!(
            compare_spatial_arms(&small_b, &small_c)
                .expect("report")
                .decision,
            PromotionDecision::InsufficientSamples
        );

        let mut bad = base.clone();
        bad[0].warm_latency_ms = f64::NAN;
        assert_eq!(
            compare_spatial_arms(&base, &bad),
            Err(SpatialEvalError::InvalidLatency)
        );
    }
}
