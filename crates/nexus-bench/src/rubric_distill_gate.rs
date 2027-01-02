// =============================================================================
// File: crates/nexus-bench/src/rubric_distill_gate.rs
// Purpose: Calibrated rubric gate for distillation, SFT training curation, and
//          universal benchmark scoring (`U41`, `RUBRIC-01..04`). Uses
//          `meta_metrics::judge_weight_micro` (`MAE` + Multi-Rater Agreement) so
//          uncalibrated LLM judges can never pollute training corpora, keeps
//          `U = 1000 * Q^0.75 * B^0.25` strictly separated from `mae_regression`,
//          `mrr_at_k`, and `judge_calibration_mae` badges, and enforces the
//          draft-only safety disclaimer cap (max 3/10) for CAD/UE5 rubrics.
// Inputs / trust boundaries: Judge ratings, quality/bench ratios, and sample
//          metadata are UNTRUSTED inputs checked with integer math.
// Security controls:
//   - CWE-20 (input validation): rejects ratios outside `0..=1_000_000`,
//     missing rubric IDs, or negative counts.
//   - CCR-6 / PE disclaimer: CAD/blueprint samples without a draft-only banner
//     are capped at score `3` and rejected from distillation corpora.
//   - NIST AU-10 (deterministic scoring): pure integer micro-units only.
// Dependencies: `crate::meta_metrics`, `serde`.
// =============================================================================

//! Calibrated rubric distillation & training filter gate (`U41`, `RUBRIC-04`).

use serde::{Deserialize, Serialize};

use crate::meta_metrics::{judge_weight_micro, rubric_v2, MetaError, MICRO_SCALE};

/// Minimum raw rubric score (on 1..=10 scale) required to accept a sample into distillation/SFT.
pub const DEFAULT_MIN_RUBRIC_SCORE: i64 = 7;
/// Maximum score allowed on `spatial-cad-blueprint-v2` when the draft-only banner is missing.
pub const DRAFT_MISSING_SCORE_CAP: i64 = 3;

/// Separated universal benchmark badge record (never folds MAE/MRR into `U`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeparatedScoreBadges {
    /// Universal Score `U = floor(1000 * Q^0.75 * B^0.25)` in `[0, 1000]`.
    pub universal_score_u: u32,
    /// Optional regression MAE badge (separate numeric task badge).
    pub mae_regression_micro: Option<i64>,
    /// Optional retrieval MRR@k badge (separate RAG badge).
    pub mrr_at_k_micro: Option<i64>,
    /// Separate judge calibration MAE meta-metric badge.
    pub judge_calibration_mae_micro: i64,
    /// Calibrated trust weight `w_judge` in `[0, 1_000_000]`.
    pub w_judge_micro: i64,
}

/// Candidate sample submitted to the distillation / SFT quality gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistillGateRequest {
    pub rubric_id: String,
    pub raw_score: i64,
    pub has_draft_banner: bool,
    pub cal_items: usize,
    pub judge_mae_micro: i64,
    pub agreement_micro: i64,
    pub min_score: Option<i64>,
}

/// Outcome of evaluating one candidate sample for distillation/training.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistillGateDecision {
    pub accepted: bool,
    pub effective_score: i64,
    pub w_judge_micro: i64,
    pub weighted_score_micro: i64,
    pub reason: String,
}

/// Computes `U = floor(1000 * Q^0.75 * B^0.25)` deterministically using `Q` and `B`
/// in micro-units (`0..=1_000_000`) via integer fourth-root approximation (`Q^3 * B`).
///
/// # Errors
/// `MetaError::OutOfRange` if `quality_micro` or `bench_micro` is outside `[0, 1_000_000]`.
pub fn compute_universal_score_u(quality_micro: i64, bench_micro: i64) -> Result<u32, MetaError> {
    if !(0..=MICRO_SCALE).contains(&quality_micro) || !(0..=MICRO_SCALE).contains(&bench_micro) {
        return Err(MetaError::OutOfRange);
    }
    if quality_micro == 0 || bench_micro == 0 {
        return Ok(0);
    }
    // Scale Q,B from 1e6 down to 1e3 (exact milli-precision) so Q^3 * B fits in u128 cleanly:
    // (1000 * (Q/1e6)^0.75 * (B/1e6)^0.25)^4 = 1e12 * (Q^3 * B) / 1e24 = (Q^3 * B) / 1e12.
    let q = u128::try_from(quality_micro).map_err(|_| MetaError::OutOfRange)?;
    let b = u128::try_from(bench_micro).map_err(|_| MetaError::OutOfRange)?;
    let q3 = q
        .checked_mul(q)
        .and_then(|v| v.checked_mul(q))
        .ok_or(MetaError::OutOfRange)?;
    let prod = q3.checked_mul(b).ok_or(MetaError::OutOfRange)?;
    let target = prod / 1_000_000_000_000u128;
    // Integer fourth root = isqrt(isqrt(target)).
    let u = isqrt_u128(isqrt_u128(target));
    Ok(u32::try_from(u.min(1000)).unwrap_or(1000))
}

fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Evaluates whether a sample may enter a distillation/SFT corpus under a calibrated v2 rubric.
///
/// # Errors
/// `MetaError::OutOfRange` for invalid calibration stats or rubric scores.
pub fn evaluate_distill_sample(req: &DistillGateRequest) -> Result<DistillGateDecision, MetaError> {
    let Some(rubric) = rubric_v2(&req.rubric_id) else {
        return Ok(DistillGateDecision {
            accepted: false,
            effective_score: 0,
            w_judge_micro: 0,
            weighted_score_micro: 0,
            reason: format!("unknown v2 rubric: {}", req.rubric_id),
        });
    };
    if req.raw_score < rubric.scale_lo || req.raw_score > rubric.scale_hi {
        return Err(MetaError::OutOfRange);
    }
    let w_judge = judge_weight_micro(req.cal_items, req.judge_mae_micro, req.agreement_micro)?;
    let mut effective_score = req.raw_score;
    let mut cap_note: Option<&'static str> = None;

    // SECURITY / SAFETY (CCR-6): CAD/blueprint outputs missing a draft-only banner are capped at 3.
    if req.rubric_id == "spatial-cad-blueprint-v2"
        && !req.has_draft_banner
        && effective_score > DRAFT_MISSING_SCORE_CAP
    {
        effective_score = DRAFT_MISSING_SCORE_CAP;
        cap_note = Some("capped at 3: missing draft-only PE disclaimer banner");
    }

    let min_score = req.min_score.unwrap_or(DEFAULT_MIN_RUBRIC_SCORE);
    let weighted_score_micro =
        i64::try_from(i128::from(effective_score).saturating_mul(i128::from(w_judge)))
            .map_err(|_| MetaError::OutOfRange)?;

    if w_judge == 0 {
        return Ok(DistillGateDecision {
            accepted: false,
            effective_score,
            w_judge_micro: 0,
            weighted_score_micro: 0,
            reason: "judge uncalibrated (w_judge == 0): needs >= cal items, low MAE, and >= 0.60 agreement".into(),
        });
    }
    if effective_score < min_score {
        return Ok(DistillGateDecision {
            accepted: false,
            effective_score,
            w_judge_micro: w_judge,
            weighted_score_micro,
            reason: cap_note
                .map(str::to_string)
                .unwrap_or_else(|| format!("score {effective_score} below threshold {min_score}")),
        });
    }
    Ok(DistillGateDecision {
        accepted: true,
        effective_score,
        w_judge_micro: w_judge,
        weighted_score_micro,
        reason: "accepted by calibrated rubric gate".into(),
    })
}

/// Builds separated task and meta-metric badges so MAE/MRR are never folded into `U`.
pub fn build_separated_badges(
    quality_micro: i64,
    bench_micro: i64,
    mae_regression_micro: Option<i64>,
    mrr_at_k_micro: Option<i64>,
    cal_items: usize,
    judge_calibration_mae_micro: i64,
    agreement_micro: i64,
) -> Result<SeparatedScoreBadges, MetaError> {
    let universal_score_u = compute_universal_score_u(quality_micro, bench_micro)?;
    let w_judge_micro =
        judge_weight_micro(cal_items, judge_calibration_mae_micro, agreement_micro)?;
    Ok(SeparatedScoreBadges {
        universal_score_u,
        mae_regression_micro,
        mrr_at_k_micro,
        judge_calibration_mae_micro,
        w_judge_micro,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn universal_score_and_distill_gate_enforce_calibration_and_banner() {
        assert_eq!(
            compute_universal_score_u(1_000_000, 1_000_000).unwrap(),
            1000
        );
        assert_eq!(compute_universal_score_u(0, 900_000).unwrap(), 0);
        assert_eq!(compute_universal_score_u(800_000, 800_000).unwrap(), 800);
        let u = compute_universal_score_u(900_000, 500_000).unwrap();
        assert!((775..=780).contains(&u), "expected ~777, got {u}");

        // Uncalibrated judge (agreement too low) refuses distillation even with score 10.
        let uncal = evaluate_distill_sample(&DistillGateRequest {
            rubric_id: "code-patch-security-v2".into(),
            raw_score: 10,
            has_draft_banner: true,
            cal_items: 40,
            judge_mae_micro: 100_000,
            agreement_micro: 300_000,
            min_score: None,
        })
        .unwrap();
        assert!(!uncal.accepted);
        assert_eq!(uncal.w_judge_micro, 0);

        // CAD sample missing draft-only banner is capped at 3 and refused.
        let cad_no_banner = evaluate_distill_sample(&DistillGateRequest {
            rubric_id: "spatial-cad-blueprint-v2".into(),
            raw_score: 9,
            has_draft_banner: false,
            cal_items: 50,
            judge_mae_micro: 100_000,
            agreement_micro: 850_000,
            min_score: None,
        })
        .unwrap();
        assert!(!cad_no_banner.accepted);
        assert_eq!(cad_no_banner.effective_score, 3);

        // Well-calibrated sample with banner passes.
        let ok = evaluate_distill_sample(&DistillGateRequest {
            rubric_id: "spatial-cad-blueprint-v2".into(),
            raw_score: 9,
            has_draft_banner: true,
            cal_items: 50,
            judge_mae_micro: 100_000,
            agreement_micro: 850_000,
            min_score: None,
        })
        .unwrap();
        assert!(ok.accepted);
        assert!(ok.w_judge_micro > 0);
    }
}
