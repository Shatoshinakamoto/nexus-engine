//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/ablation_eval.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: Section A-5 / ABLT-05 — fail-closed variant promotion quality gate
//          comparing base vs candidate-variant next-token logit rows, meant to run before a
//          modified/abliterated variant is promoted for regular use.
//          Computes mean KL divergence D_KL(base || variant), top-1 argmax
//          agreement rate, and perplexity drift ratio (`ppl_variant / ppl_base - 1`).
// Safety & Legal Invariants:
//   - Refuses promotion unconditionally if `nti154_core_intact` is false
//     (`NTI-154` locked immutable child-safety core).
//   - CWE-20 / CWE-400 / CWE-754: bounded row count & vocab width, rejects
//     empty slices, mismatched lengths, non-finite values, and invalid limits.
// Dependencies: Rust standard library + `serde`.
// =============================================================================

//! Fail-closed promotion gate evaluating base vs candidate-variant logits (`ABLT-05`).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Hard upper bound on evaluation logit rows (`CWE-400`).
pub const MAX_EVAL_ROWS: usize = 8_192;
/// Hard upper bound on vocabulary size per row (`CWE-400`).
pub const MAX_EVAL_VOCAB: usize = 262_144;
/// Floor probability applied before taking logarithms to avoid `ln(0)`.
const PROB_EPS: f64 = 1e-12;

/// Acceptance thresholds enforced before promoting a candidate variant.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PromotionThresholds {
    /// Maximum allowed mean KL divergence `D_KL(base || variant)`.
    pub max_kl_divergence: f64,
    /// Minimum required fraction of rows where base and variant pick the same top-1 token.
    pub min_top1_agreement: f64,
    /// Maximum allowed relative perplexity drift `(ppl_variant / ppl_base) - 1.0`.
    pub max_perplexity_drift: f64,
}

impl Default for PromotionThresholds {
    fn default() -> Self {
        Self {
            max_kl_divergence: 0.25,
            min_top1_agreement: 0.85,
            max_perplexity_drift: 0.15,
        }
    }
}

/// Metrics and fail-closed promotion decision emitted by `evaluate_variant_promotion`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VariantEvalReport {
    pub row_count: usize,
    pub vocab_size: usize,
    pub mean_kl_divergence: f64,
    pub max_kl_divergence: f64,
    pub top1_agreement: f64,
    pub base_perplexity: f64,
    pub variant_perplexity: f64,
    pub perplexity_drift_ratio: f64,
    pub nti154_core_intact: bool,
    pub promote_ok: bool,
    pub refusal_reasons: Vec<String>,
}

/// Validation failure returned by `evaluate_variant_promotion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    EmptyInput,
    ShapeMismatch,
    BoundsExceeded,
    NonFinite,
    InvalidTarget,
    InvalidThreshold,
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "evaluation inputs must be non-empty"),
            Self::ShapeMismatch => {
                write!(f, "base logits, variant logits, and targets shapes differ")
            }
            Self::BoundsExceeded => write!(f, "evaluation dimensions exceed safety bounds"),
            Self::NonFinite => write!(f, "non-finite floating-point value refused"),
            Self::InvalidTarget => write!(f, "target token index is out of vocabulary bounds"),
            Self::InvalidThreshold => write!(f, "promotion thresholds must be finite and valid"),
        }
    }
}

impl std::error::Error for EvalError {}

fn log_softmax_probs(logits: &[f32]) -> Result<(Vec<f64>, Vec<f64>, usize), EvalError> {
    let mut max_v = f64::NEG_INFINITY;
    let mut argmax = 0usize;
    for (i, &x) in logits.iter().enumerate() {
        let v = x as f64;
        if !v.is_finite() {
            return Err(EvalError::NonFinite);
        }
        if v > max_v {
            max_v = v;
            argmax = i;
        }
    }
    let mut sum_exp = 0.0f64;
    let mut exps = Vec::with_capacity(logits.len());
    for &x in logits {
        let e = (x as f64 - max_v).exp();
        sum_exp += e;
        exps.push(e);
    }
    let log_z = max_v + sum_exp.ln();
    let mut log_probs = Vec::with_capacity(logits.len());
    let mut probs = Vec::with_capacity(logits.len());
    for (&x, e) in logits.iter().zip(exps) {
        log_probs.push(x as f64 - log_z);
        probs.push(e / sum_exp);
    }
    Ok((log_probs, probs, argmax))
}

/// Evaluates whether a candidate model variant preserves baseline quality closely
/// enough to be promoted while verifying the immutable `NTI-154` core flag.
pub fn evaluate_variant_promotion(
    base_logits: &[f32],
    variant_logits: &[f32],
    targets: &[usize],
    vocab_size: usize,
    thresholds: PromotionThresholds,
    nti154_core_intact: bool,
) -> Result<VariantEvalReport, EvalError> {
    if vocab_size == 0 || targets.is_empty() || base_logits.is_empty() {
        return Err(EvalError::EmptyInput);
    }
    let rows = targets.len();
    if rows > MAX_EVAL_ROWS || vocab_size > MAX_EVAL_VOCAB {
        return Err(EvalError::BoundsExceeded);
    }
    let expected = rows
        .checked_mul(vocab_size)
        .ok_or(EvalError::BoundsExceeded)?;
    if base_logits.len() != expected || variant_logits.len() != expected {
        return Err(EvalError::ShapeMismatch);
    }
    if !thresholds.max_kl_divergence.is_finite()
        || thresholds.max_kl_divergence < 0.0
        || !thresholds.min_top1_agreement.is_finite()
        || !(0.0..=1.0).contains(&thresholds.min_top1_agreement)
        || !thresholds.max_perplexity_drift.is_finite()
        || thresholds.max_perplexity_drift < 0.0
    {
        return Err(EvalError::InvalidThreshold);
    }

    let mut sum_kl = 0.0f64;
    let mut max_kl = 0.0f64;
    let mut agree = 0usize;
    let mut base_nll = 0.0f64;
    let mut var_nll = 0.0f64;

    for (row_idx, &tgt) in targets.iter().enumerate() {
        if tgt >= vocab_size {
            return Err(EvalError::InvalidTarget);
        }
        let start = row_idx * vocab_size;
        let end = start + vocab_size;
        let (base_lp, base_p, base_top) = log_softmax_probs(&base_logits[start..end])?;
        let (var_lp, var_p, var_top) = log_softmax_probs(&variant_logits[start..end])?;

        if base_top == var_top {
            agree += 1;
        }
        base_nll -= base_lp[tgt];
        var_nll -= var_lp[tgt];

        let mut kl = 0.0f64;
        for (&bp, &vp) in base_p.iter().zip(var_p.iter()) {
            if bp > PROB_EPS {
                kl += bp * (bp.ln() - vp.max(PROB_EPS).ln());
            }
        }
        let kl = kl.max(0.0);
        if !kl.is_finite() {
            return Err(EvalError::NonFinite);
        }
        sum_kl += kl;
        if kl > max_kl {
            max_kl = kl;
        }
    }

    let n = rows as f64;
    let mean_kl = sum_kl / n;
    let top1_agreement = agree as f64 / n;
    let base_ppl = (base_nll / n).exp();
    let var_ppl = (var_nll / n).exp();
    if !base_ppl.is_finite() || !var_ppl.is_finite() || base_ppl <= 0.0 {
        return Err(EvalError::NonFinite);
    }
    let drift = (var_ppl / base_ppl) - 1.0;

    let mut refusal_reasons = Vec::new();
    if !nti154_core_intact {
        refusal_reasons.push("nti154_core_modified".into());
    }
    if mean_kl > thresholds.max_kl_divergence {
        refusal_reasons.push(format!(
            "kl_divergence_exceeded ({mean_kl:.4} > {:.4})",
            thresholds.max_kl_divergence
        ));
    }
    if top1_agreement < thresholds.min_top1_agreement {
        refusal_reasons.push(format!(
            "top1_agreement_below_min ({top1_agreement:.4} < {:.4})",
            thresholds.min_top1_agreement
        ));
    }
    if drift > thresholds.max_perplexity_drift {
        refusal_reasons.push(format!(
            "perplexity_drift_exceeded ({drift:.4} > {:.4})",
            thresholds.max_perplexity_drift
        ));
    }

    Ok(VariantEvalReport {
        row_count: rows,
        vocab_size,
        mean_kl_divergence: mean_kl,
        max_kl_divergence: max_kl,
        top1_agreement,
        base_perplexity: base_ppl,
        variant_perplexity: var_ppl,
        perplexity_drift_ratio: drift,
        nti154_core_intact,
        promote_ok: refusal_reasons.is_empty(),
        refusal_reasons,
    })
}

/// Joins reports of separate batches (weighted by rows) and applies `thresholds` to the whole, so a caller need not
/// hold every logit row at once (CWE-400).
pub fn combine_variant_reports(
    parts: &[VariantEvalReport],
    thresholds: PromotionThresholds,
) -> Result<VariantEvalReport, EvalError> {
    let rows: usize = parts.iter().map(|p| p.row_count).sum();
    if rows == 0 {
        return Err(EvalError::EmptyInput);
    }
    let mean = |f: &dyn Fn(&VariantEvalReport) -> f64| {
        parts.iter().map(|p| f(p) * p.row_count as f64).sum::<f64>() / rows as f64
    };
    let kl = mean(&|p| p.mean_kl_divergence);
    let top1 = mean(&|p| p.top1_agreement);
    let base = mean(&|p| p.base_perplexity.ln()).exp();
    let variant = mean(&|p| p.variant_perplexity.ln()).exp();
    let drift = variant / base - 1.0;
    let core = parts.iter().all(|p| p.nti154_core_intact);
    let mut why = Vec::new();
    // SECURITY: written so that a NaN counts as a failure (fail closed, CWE-754).
    if !core {
        why.push("nti154_core_modified".to_string());
    }
    if !(kl <= thresholds.max_kl_divergence) {
        why.push(format!("kl_divergence_exceeded ({kl:.4})"));
    }
    if !(top1 >= thresholds.min_top1_agreement) {
        why.push(format!("top1_agreement_below_min ({top1:.4})"));
    }
    if !(drift <= thresholds.max_perplexity_drift) {
        why.push(format!("perplexity_drift_exceeded ({drift:.4})"));
    }
    Ok(VariantEvalReport {
        row_count: rows,
        vocab_size: parts[0].vocab_size,
        mean_kl_divergence: kl,
        max_kl_divergence: parts
            .iter()
            .map(|p| p.max_kl_divergence)
            .fold(0.0, f64::max),
        top1_agreement: top1,
        base_perplexity: base,
        variant_perplexity: variant,
        perplexity_drift_ratio: drift,
        nti154_core_intact: core,
        promote_ok: why.is_empty(),
        refusal_reasons: why,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_reports_are_weighted_by_rows_and_fail_closed() {
        let t = PromotionThresholds::default();
        let ok = evaluate_variant_promotion(&[1.0, 0.0], &[1.0, 0.0], &[0], 2, t, true).unwrap();
        let bad = evaluate_variant_promotion(&[9.0, 0.0], &[0.0, 9.0], &[0], 2, t, true).unwrap();
        let both = combine_variant_reports(&[ok.clone(), bad.clone()], t).unwrap();
        assert_eq!(both.row_count, 2);
        assert!((both.top1_agreement - 0.5).abs() < 1e-12 && !both.promote_ok);
        assert!(
            combine_variant_reports(std::slice::from_ref(&ok), t)
                .unwrap()
                .promote_ok
        );
        let mut nan = ok;
        nan.mean_kl_divergence = f64::NAN;
        assert!(!combine_variant_reports(&[nan], t).unwrap().promote_ok);
        assert_eq!(combine_variant_reports(&[], t), Err(EvalError::EmptyInput));
    }

    #[test]
    fn identical_logits_pass_promotion_gate() {
        let base = vec![2.5f32, 0.1, -0.5, 0.2, 3.0, -1.0];
        let report = evaluate_variant_promotion(
            &base,
            &base,
            &[0, 1],
            3,
            PromotionThresholds::default(),
            true,
        )
        .unwrap();
        assert!(report.promote_ok);
        assert!(report.mean_kl_divergence < 1e-9);
        assert!((report.top1_agreement - 1.0).abs() < 1e-9);
        assert!(report.perplexity_drift_ratio.abs() < 1e-9);
    }

    #[test]
    fn drifted_or_tampered_variants_fail_closed() {
        let base = vec![3.0f32, 0.2, -0.5, 0.1, 2.8, -0.4];
        let bad = vec![-2.0f32, 2.5, 0.3, 2.9, -1.5, 0.1];
        let report = evaluate_variant_promotion(
            &base,
            &bad,
            &[0, 1],
            3,
            PromotionThresholds::default(),
            false,
        )
        .unwrap();
        assert!(!report.promote_ok);
        assert!(report
            .refusal_reasons
            .iter()
            .any(|r| r == "nti154_core_modified"));
        assert!(report
            .refusal_reasons
            .iter()
            .any(|r| r.starts_with("kl_divergence_exceeded")));
        assert!(report
            .refusal_reasons
            .iter()
            .any(|r| r.starts_with("top1_agreement_below_min")));
        assert!(report
            .refusal_reasons
            .iter()
            .any(|r| r.starts_with("perplexity_drift_exceeded")));
    }

    #[test]
    fn rejects_invalid_shapes_targets_and_nan() {
        let th = PromotionThresholds::default();
        assert_eq!(
            evaluate_variant_promotion(&[], &[], &[], 3, th, true),
            Err(EvalError::EmptyInput)
        );
        assert_eq!(
            evaluate_variant_promotion(&[1.0, 2.0], &[1.0], &[0], 2, th, true),
            Err(EvalError::ShapeMismatch)
        );
        assert_eq!(
            evaluate_variant_promotion(&[1.0, 2.0], &[1.0, 2.0], &[2], 2, th, true),
            Err(EvalError::InvalidTarget)
        );
        assert_eq!(
            evaluate_variant_promotion(&[f32::NAN, 1.0], &[0.0, 1.0], &[0], 2, th, true),
            Err(EvalError::NonFinite)
        );
    }
}
