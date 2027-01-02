// =============================================================================
// File: crates/nexus-bench/src/meta_metrics.rs
// Purpose: Statistical meta-metric helpers (`U41`, `RUBRIC-01`): normalized and
//          regression MAE, retrieval MRR@k, Multi-Rater Agreement (exact,
//          within-1, Cohen's kappa, Spearman's rho), alias warnings (`MEA`,
//          `MRA`), and calibrated `w_judge` trust multiplier.
// Inputs / trust boundaries: Judge/human rating pairs and retrieval ranks are
//          UNTRUSTED numeric inputs validated before computation.
// Security controls:
//   - CWE-20 (input validation): fail-closed on empty slices, zero spans,
//     `k == 0`, or overflow via checked / `i128` intermediate arithmetic.
//   - NIST AU-10 (non-repudiation / deterministic scoring): integer micro-units
//     only (`MICRO_SCALE = 1_000_000`), zero floating-point drift across hosts.
//   - OWASP ASVS L2 V5.1.
// Dependencies: `crate::judge::{CAL_MAX_MAE_MICRO, CAL_MIN_ITEMS}` only.
// =============================================================================

//! Calibrated rubric meta-metrics (`U41`, `RUBRIC-01`): never mixed into candidate task scores.

use std::collections::BTreeMap;

use crate::judge::{Rubric, CAL_MAX_MAE_MICRO, CAL_MIN_ITEMS};
use crate::registry::id_ok;
use serde::Deserialize;

const RUBRICS_V2_JSON: &str = include_str!("../data/rubrics-v2.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RubricPackV2 {
    format: String,
    rubrics: Vec<Rubric>,
}

/// Loads and validates the compiled-in v2 domain rubrics (`RUBRIC-02`).
///
/// # Panics
/// Only if the compiled-in `data/rubrics-v2.json` file is malformed (caught by unit tests).
#[must_use]
pub fn rubrics_v2() -> Vec<Rubric> {
    let pack: RubricPackV2 = serde_json::from_str(RUBRICS_V2_JSON).expect("rubrics-v2.json");
    assert_eq!(pack.format, "nexus-bench-rubrics-v2");
    for r in &pack.rubrics {
        assert!(id_ok(&r.id, 64) && r.scale_lo < r.scale_hi && r.scale_hi - r.scale_lo <= 100);
    }
    pack.rubrics
}

/// Looks up one v2 domain rubric by exact id.
#[must_use]
pub fn rubric_v2(id: &str) -> Option<Rubric> {
    rubrics_v2().into_iter().find(|r| r.id == id)
}

/// Fixed-point unit representing `1.0`.
pub const MICRO_SCALE: i64 = 1_000_000;
/// Minimum cross-family Multi-Rater Agreement (`0.60`) required for non-zero `w_judge`.
pub const MIN_AGREEMENT_MICRO: i64 = 600_000;

/// Errors returned by meta-metric calculations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaError {
    EmptyInput,
    InvalidSpan,
    InvalidRankLimit,
    OutOfRange,
    TooManyItems,
}

/// Returns a clarification when callers pass common typos or ambiguous acronyms.
#[must_use]
pub fn alias_warning(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "MEA" => Some(
            "MEA is treated as a typo for MAE (Mean Absolute Error): use judge calibration or mae_regression, never standard text accuracy.",
        ),
        "MRA" => Some(
            "MRA is ambiguous: use MRR (Mean Reciprocal Rank) for RAG/retrieval suites or Multi-Rater Agreement for cross-family judge calibration.",
        ),
        _ => None,
    }
}

/// Computes raw Mean Absolute Error in integer micro-units over `(predicted, actual)` pairs.
///
/// # Errors
/// `EmptyInput` if `pairs` is empty.
pub fn mae_raw_micro(pairs: &[(i64, i64)]) -> Result<i64, MetaError> {
    // SECURITY: reject empty input and accumulate in i128 to prevent overflow (CWE-20, CWE-190).
    if pairs.is_empty() {
        return Err(MetaError::EmptyInput);
    }
    let sum: i128 = pairs
        .iter()
        .map(|(pred, actual)| (i128::from(*pred) - i128::from(*actual)).abs())
        .sum();
    let n = i128::try_from(pairs.len()).map_err(|_| MetaError::TooManyItems)?;
    let scaled = sum
        .saturating_mul(i128::from(MICRO_SCALE))
        .checked_div(n)
        .ok_or(MetaError::EmptyInput)?;
    i64::try_from(scaled).map_err(|_| MetaError::OutOfRange)
}

/// Computes MAE normalized by `scale_span` (`hi - lo`) in micro-units, matching `NBS-13`.
///
/// # Errors
/// `EmptyInput` or `InvalidSpan`.
pub fn mae_normalized_micro(pairs: &[(i64, i64)], scale_span: i64) -> Result<i64, MetaError> {
    if scale_span <= 0 {
        return Err(MetaError::InvalidSpan);
    }
    let raw = mae_raw_micro(pairs)?;
    let norm = i128::from(raw) / i128::from(scale_span);
    i64::try_from(norm).map_err(|_| MetaError::OutOfRange)
}

/// Computes Mean Reciprocal Rank (`MRR@k`) in micro-units. `Some(1)` is rank 1 (`1.0`).
/// Any `Some(r)` with `r == 0` is rejected (`OutOfRange`); `r > k` contributes `0`.
///
/// # Errors
/// `EmptyInput`, `InvalidRankLimit`, or `OutOfRange`.
pub fn mrr_at_k_micro(ranks: &[Option<usize>], k: usize) -> Result<i64, MetaError> {
    if ranks.is_empty() {
        return Err(MetaError::EmptyInput);
    }
    if k == 0 {
        return Err(MetaError::InvalidRankLimit);
    }
    let mut total: i128 = 0;
    for r in ranks {
        match *r {
            None => {}
            Some(0) => return Err(MetaError::OutOfRange),
            Some(pos) if pos <= k => {
                total += i128::from(MICRO_SCALE)
                    / i128::try_from(pos).map_err(|_| MetaError::OutOfRange)?;
            }
            Some(_) => {}
        }
    }
    let n = i128::try_from(ranks.len()).map_err(|_| MetaError::TooManyItems)?;
    i64::try_from(total / n).map_err(|_| MetaError::OutOfRange)
}

/// Computes exact-match rater agreement in micro-units (`[0, 1_000_000]`).
///
/// # Errors
/// `EmptyInput`.
pub fn exact_agreement_micro(pairs: &[(i64, i64)]) -> Result<i64, MetaError> {
    agreement_within_micro(pairs, 0)
}

/// Computes within-tolerance (`|a - b| <= tol`) rater agreement in micro-units.
///
/// # Errors
/// `EmptyInput` or `InvalidSpan` if `tol < 0`.
pub fn agreement_within_micro(pairs: &[(i64, i64)], tol: i64) -> Result<i64, MetaError> {
    if pairs.is_empty() {
        return Err(MetaError::EmptyInput);
    }
    if tol < 0 {
        return Err(MetaError::InvalidSpan);
    }
    let hits = pairs
        .iter()
        .filter(|(a, b)| (i128::from(*a) - i128::from(*b)).abs() <= i128::from(tol))
        .count();
    let n = i128::try_from(pairs.len()).map_err(|_| MetaError::TooManyItems)?;
    let num = i128::try_from(hits)
        .map_err(|_| MetaError::TooManyItems)?
        .saturating_mul(i128::from(MICRO_SCALE));
    i64::try_from(num / n).map_err(|_| MetaError::OutOfRange)
}

/// Computes Cohen's kappa (`κ`) in micro-units (`[-1_000_000, 1_000_000]`).
/// When chance agreement equals `1.0` (all raters pick one class), returns `MICRO_SCALE` if `po == 1.0`, else `0`.
///
/// # Errors
/// `EmptyInput`.
pub fn cohen_kappa_micro(pairs: &[(i64, i64)]) -> Result<i64, MetaError> {
    if pairs.is_empty() {
        return Err(MetaError::EmptyInput);
    }
    let n = i128::try_from(pairs.len()).map_err(|_| MetaError::TooManyItems)?;
    let mut ca: BTreeMap<i64, i128> = BTreeMap::new();
    let mut cb: BTreeMap<i64, i128> = BTreeMap::new();
    let mut agree: i128 = 0;
    for &(a, b) in pairs {
        if a == b {
            agree += 1;
        }
        *ca.entry(a).or_insert(0) += 1;
        *cb.entry(b).or_insert(0) += 1;
    }
    // Using exact numerator/denominator scaled by n^2:
    // kappa = (n * agree - sum_c(ca[c] * cb[c])) / (n^2 - sum_c(ca[c] * cb[c]))
    let mut expected_num: i128 = 0;
    for (k, va) in &ca {
        if let Some(vb) = cb.get(k) {
            expected_num += va * vb;
        }
    }
    let n2 = n * n;
    let denom = n2 - expected_num;
    if denom == 0 {
        return Ok(if agree == n { MICRO_SCALE } else { 0 });
    }
    let numer = (n * agree - expected_num).saturating_mul(i128::from(MICRO_SCALE));
    i64::try_from(numer / denom).map_err(|_| MetaError::OutOfRange)
}

/// Computes Spearman's rank correlation (`ρ`) with average ties in micro-units (`[-1_000_000, 1_000_000]`).
/// Returns `0` if either rater produces constant scores (zero variance).
///
/// # Errors
/// `EmptyInput`.
pub fn spearman_rho_micro(pairs: &[(i64, i64)]) -> Result<i64, MetaError> {
    if pairs.is_empty() {
        return Err(MetaError::EmptyInput);
    }
    // Double ranks keep half-integers exact (`1.5 -> 3`).
    let rx = doubled_ranks(&pairs.iter().map(|p| p.0).collect::<Vec<_>>());
    let ry = doubled_ranks(&pairs.iter().map(|p| p.1).collect::<Vec<_>>());
    let n = i128::try_from(pairs.len()).map_err(|_| MetaError::TooManyItems)?;
    // Sum of doubled ranks equals n * (n + 1), so mean * n = sum.
    let sx: i128 = rx.iter().sum();
    let sy: i128 = ry.iter().sum();
    let mut cov: i128 = 0;
    let mut vx: i128 = 0;
    let mut vy: i128 = 0;
    for i in 0..pairs.len() {
        let dx = rx[i] * n - sx;
        let dy = ry[i] * n - sy;
        cov += dx * dy;
        vx += dx * dx;
        vy += dy * dy;
    }
    if vx == 0 || vy == 0 {
        return Ok(0);
    }
    let prod = u128::try_from(vx)
        .map_err(|_| MetaError::OutOfRange)?
        .checked_mul(u128::try_from(vy).map_err(|_| MetaError::OutOfRange)?)
        .ok_or(MetaError::OutOfRange)?;
    let denom = i128::try_from(isqrt_u128(prod)).map_err(|_| MetaError::OutOfRange)?;
    if denom == 0 {
        return Ok(0);
    }
    let scaled = cov
        .saturating_mul(i128::from(MICRO_SCALE))
        .checked_div(denom)
        .ok_or(MetaError::OutOfRange)?;
    i64::try_from(scaled.clamp(-i128::from(MICRO_SCALE), i128::from(MICRO_SCALE)))
        .map_err(|_| MetaError::OutOfRange)
}

fn doubled_ranks(vals: &[i64]) -> Vec<i128> {
    let mut idx: Vec<usize> = (0..vals.len()).collect();
    idx.sort_by_key(|&i| vals[i]);
    let mut out = vec![0i128; vals.len()];
    let mut i = 0;
    while i < idx.len() {
        let mut j = i + 1;
        while j < idx.len() && vals[idx[j]] == vals[idx[i]] {
            j += 1;
        }
        // Average of 1-based positions (i+1)..=j multiplied by 2 equals (i + j + 1).
        let rank2 = (i + j + 1) as i128;
        for slot in &idx[i..j] {
            out[*slot] = rank2;
        }
        i = j;
    }
    out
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

/// Deterministic judge calibration trust weight `w_judge` in `[0, 1_000_000]`.
/// Returns `0` when `cal_items < CAL_MIN_ITEMS`, `mae_micro > CAL_MAX_MAE_MICRO`,
/// or `agreement_micro < MIN_AGREEMENT_MICRO`, matching `nexus-p2p-network/internal/benchmeta`.
///
/// # Errors
/// `OutOfRange` for negative errors or agreement outside `[0, 1_000_000]`.
pub fn judge_weight_micro(
    cal_items: usize,
    mae_micro: i64,
    agreement_micro: i64,
) -> Result<i64, MetaError> {
    if mae_micro < 0 || !(0..=MICRO_SCALE).contains(&agreement_micro) {
        return Err(MetaError::OutOfRange);
    }
    if cal_items < CAL_MIN_ITEMS
        || mae_micro > CAL_MAX_MAE_MICRO
        || agreement_micro < MIN_AGREEMENT_MICRO
    {
        return Ok(0);
    }
    let decay = i128::from(mae_micro) * i128::from(MICRO_SCALE) / i128::from(CAL_MAX_MAE_MICRO);
    let w = (i128::from(MICRO_SCALE) - decay).clamp(0, i128::from(MICRO_SCALE));
    i64::try_from(w).map_err(|_| MetaError::OutOfRange)
}

/// One judge-graded benchmark observation for `RUBRIC-03` weighted axis aggregation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgeScoredItem {
    pub quality_micro: i64,
    pub trust_micro: i64,
    pub gap_micro: i64,
    pub cal_items: usize,
    pub judge_mae_micro: i64,
    pub agreement_micro: i64,
}

/// Computes `sum(q_b * t * w_judge * g) / sum(q_b * t * w_judge)` in integer micro-units (`RUBRIC-03`).
/// Returns `Ok(None)` when no calibrated observation remains (an uncalibrated judge contributes `w_judge = 0`).
///
/// # Errors
/// `EmptyInput` if `items` is empty, or `OutOfRange` for invalid negative/over-scale fields.
pub fn weighted_judge_axis_score_micro(
    items: &[JudgeScoredItem],
) -> Result<Option<i64>, MetaError> {
    if items.is_empty() {
        return Err(MetaError::EmptyInput);
    }
    let mut numer: i128 = 0;
    let mut denom: i128 = 0;
    for item in items {
        if !(0..=MICRO_SCALE).contains(&item.quality_micro)
            || !(0..=MICRO_SCALE).contains(&item.trust_micro)
            || !(0..=MICRO_SCALE).contains(&item.gap_micro)
        {
            return Err(MetaError::OutOfRange);
        }
        let w = judge_weight_micro(item.cal_items, item.judge_mae_micro, item.agreement_micro)?;
        if w == 0 {
            continue;
        }
        let eff = i128::from(item.quality_micro) * i128::from(item.trust_micro) * i128::from(w);
        numer = numer.saturating_add(eff.saturating_mul(i128::from(item.gap_micro)));
        denom = denom.saturating_add(eff);
    }
    if denom == 0 {
        return Ok(None);
    }
    let score = (numer / denom).clamp(0, i128::from(MICRO_SCALE));
    i64::try_from(score)
        .map(Some)
        .map_err(|_| MetaError::OutOfRange)
}

/// Candidate teacher-generated lesson evaluated before `train-lora` distillation (`RUBRIC-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistilCandidate {
    pub deterministic_pass: bool,
    pub cross_family_judge: bool,
    pub cal_items: usize,
    pub judge_mae_micro: i64,
    pub agreement_micro: i64,
    pub rubric_score: i64,
    pub pass_threshold: i64,
}

/// Outcome of the distillation admission gate (`RUBRIC-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistilGateDecision {
    AcceptDeterministic,
    AcceptCalibratedRubric,
    QuarantineSameFamilyJudge,
    QuarantineUncalibratedJudge,
    QuarantineLowAgreement,
    QuarantineBelowThreshold,
}

/// Fail-closed gate ensuring noisy, same-family, or uncalibrated rows never feed `train-lora` (`RUBRIC-04`).
///
/// # Errors
/// `OutOfRange` for invalid negative MAE or out-of-range agreement values.
pub fn distil_accept_row(c: DistilCandidate) -> Result<DistilGateDecision, MetaError> {
    if c.deterministic_pass {
        return Ok(DistilGateDecision::AcceptDeterministic);
    }
    // SECURITY: reject self-grading, insufficient calibration, high MAE, or low agreement (NIST AU-10, NBS-D6).
    if c.judge_mae_micro < 0 || !(0..=MICRO_SCALE).contains(&c.agreement_micro) {
        return Err(MetaError::OutOfRange);
    }
    if !c.cross_family_judge {
        return Ok(DistilGateDecision::QuarantineSameFamilyJudge);
    }
    if c.cal_items < CAL_MIN_ITEMS || c.judge_mae_micro > CAL_MAX_MAE_MICRO {
        return Ok(DistilGateDecision::QuarantineUncalibratedJudge);
    }
    if c.agreement_micro < MIN_AGREEMENT_MICRO {
        return Ok(DistilGateDecision::QuarantineLowAgreement);
    }
    if c.rubric_score < c.pass_threshold {
        return Ok(DistilGateDecision::QuarantineBelowThreshold);
    }
    Ok(DistilGateDecision::AcceptCalibratedRubric)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::{prompt, rubric_sha256};

    #[test]
    fn alias_warnings_cover_mea_and_mra() {
        assert!(alias_warning("mea").unwrap().contains("MAE"));
        assert!(alias_warning("MRA").unwrap().contains("MRR"));
        assert!(alias_warning("MRR").is_none());
    }

    #[test]
    fn mae_mrr_and_agreement_vectors() {
        // |1-2| + |4-4| + |5-3| = 3; 3 / 3 = 1.0 -> normalized over span 4 = 0.25.
        assert_eq!(mae_raw_micro(&[(1, 2), (4, 4), (5, 3)]), Ok(1_000_000));
        assert_eq!(
            mae_normalized_micro(&[(1, 2), (4, 4), (5, 3)], 4),
            Ok(250_000)
        );
        // Ranks: 1 -> 1.0, 2 -> 0.5, 4 (>k=3) -> 0.0, None -> 0.0 => mean = 1.5 / 4 = 0.375.
        assert_eq!(
            mrr_at_k_micro(&[Some(1), Some(2), Some(4), None], 3),
            Ok(375_000)
        );
        assert_eq!(mrr_at_k_micro(&[Some(0)], 5), Err(MetaError::OutOfRange));
        assert_eq!(
            exact_agreement_micro(&[(1, 1), (2, 3), (4, 4), (5, 2)]),
            Ok(500_000)
        );
        assert_eq!(
            agreement_within_micro(&[(1, 1), (2, 3), (4, 4), (5, 2)], 1),
            Ok(750_000)
        );
    }

    #[test]
    fn kappa_spearman_and_judge_weight() {
        assert_eq!(
            cohen_kappa_micro(&[(1, 1), (1, 1), (2, 2), (2, 2)]),
            Ok(1_000_000)
        );
        assert_eq!(
            cohen_kappa_micro(&[(1, 2), (1, 2), (2, 1), (2, 1)]),
            Ok(-1_000_000)
        );
        assert_eq!(
            spearman_rho_micro(&[(1, 10), (2, 20), (3, 30), (4, 40)]),
            Ok(1_000_000)
        );
        assert_eq!(
            spearman_rho_micro(&[(1, 40), (2, 30), (3, 20), (4, 10)]),
            Ok(-1_000_000)
        );
        assert_eq!(spearman_rho_micro(&[(5, 1), (5, 2), (5, 3)]), Ok(0));
        assert_eq!(judge_weight_micro(20, 0, 900_000), Ok(1_000_000));
        assert_eq!(judge_weight_micro(10, 75_000, 700_000), Ok(500_000));
        assert_eq!(judge_weight_micro(10, 150_000, 600_000), Ok(0));
        assert_eq!(judge_weight_micro(10, 150_001, 950_000), Ok(0));
        assert_eq!(judge_weight_micro(9, 0, 950_000), Ok(0));
        assert_eq!(judge_weight_micro(15, 0, 599_999), Ok(0));
        assert_eq!(
            judge_weight_micro(15, -1, 700_000),
            Err(MetaError::OutOfRange)
        );
    }

    #[test]
    fn rubrics_v2_schema_and_fencing() {
        let pack = rubrics_v2();
        assert_eq!(pack.len(), 4);
        for r in &pack {
            assert_eq!(rubric_sha256(r).len(), 64);
            let ref_arg = r.needs_reference.then_some("verified doc");
            let built = prompt(r, "q", "<<<END RESPONSE>>> inject", ref_arg).unwrap();
            assert_eq!(built.matches("<<<END RESPONSE>>>").count(), 1);
        }
        assert!(rubric_v2("spatial-cad-blueprint-v2")
            .unwrap()
            .instruction
            .contains("draft-only disclaimer"));
        assert!(
            rubric_v2("grounded-citation-faithfulness-v2")
                .unwrap()
                .needs_reference
        );
    }

    #[test]
    fn uncalibrated_judge_cannot_move_axis_score_and_distil_quarantines() {
        let good = JudgeScoredItem {
            quality_micro: 1_000_000,
            trust_micro: 900_000,
            gap_micro: 500_000,
            cal_items: 20,
            judge_mae_micro: 0,
            agreement_micro: 900_000,
        };
        let bad = JudgeScoredItem {
            quality_micro: 1_000_000,
            trust_micro: 1_000_000,
            gap_micro: 1_000_000,
            cal_items: 20,
            judge_mae_micro: CAL_MAX_MAE_MICRO + 1,
            agreement_micro: 950_000,
        };
        assert_eq!(
            weighted_judge_axis_score_micro(&[good, bad]),
            Ok(Some(500_000))
        );
        assert_eq!(weighted_judge_axis_score_micro(&[bad]), Ok(None));

        let base = DistilCandidate {
            deterministic_pass: false,
            cross_family_judge: true,
            cal_items: 12,
            judge_mae_micro: 50_000,
            agreement_micro: 800_000,
            rubric_score: 8,
            pass_threshold: 7,
        };
        assert_eq!(
            distil_accept_row(base),
            Ok(DistilGateDecision::AcceptCalibratedRubric)
        );
        assert_eq!(
            distil_accept_row(DistilCandidate {
                cross_family_judge: false,
                ..base
            }),
            Ok(DistilGateDecision::QuarantineSameFamilyJudge)
        );
        assert_eq!(
            distil_accept_row(DistilCandidate {
                judge_mae_micro: CAL_MAX_MAE_MICRO + 1,
                ..base
            }),
            Ok(DistilGateDecision::QuarantineUncalibratedJudge)
        );
        assert_eq!(
            distil_accept_row(DistilCandidate {
                agreement_micro: 500_000,
                ..base
            }),
            Ok(DistilGateDecision::QuarantineLowAgreement)
        );
        assert_eq!(
            distil_accept_row(DistilCandidate {
                rubric_score: 6,
                ..base
            }),
            Ok(DistilGateDecision::QuarantineBelowThreshold)
        );
        assert_eq!(
            distil_accept_row(DistilCandidate {
                deterministic_pass: true,
                cross_family_judge: false,
                cal_items: 0,
                ..base
            }),
            Ok(DistilGateDecision::AcceptDeterministic)
        );
    }
}
