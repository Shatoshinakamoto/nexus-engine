//! Answer confidence from the model's own top-1 probabilities (arena lab L9, escalation signal).
//!
//! Purpose: a cheap signal a router can use to decide whether to hand a request to a bigger model ("climb up").
//! The arena ideas lab measured that a low top-1 probability flags wrong next tokens with AUROC 0.86-0.89 on three
//! real models (docs/research/arena-ideas-catalog.md, L9), better than entropy (0.83-0.87).
//!
//! How: at every sampled step the engine passes the raw logits (before temperature, penalties or logit bias) to
//! [`ConfidenceTracker::observe`], which adds the top-1 softmax probability. [`ConfidenceTracker::report`] gives
//! the mean, the minimum and the share of steps below [`LOW_TOP1`]. The report is attached to
//! `GenerationResult::confidence`; it never changes which token is sampled.
//!
//! Inputs: logits from the engine (trusted, but may contain non-finite values from a broken model).
//! Security: non-finite logits are skipped, never propagated (CWE-754); no allocation per step; O(vocab) work per
//! sampled token (well under 1% of a decode step). Removable: delete this file, its `mod` line and the two calls.

use serde::{Deserialize, Serialize};

/// A step whose top-1 probability is below this counts as "unsure".
pub const LOW_TOP1: f32 = 0.5;

/// Summary of the top-1 probabilities of one answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ConfidenceReport {
    /// Sampled steps observed (forced tokens and accepted speculative drafts are not counted).
    pub steps: u32,
    /// Mean top-1 probability over the steps.
    pub mean_top1: f32,
    /// Lowest top-1 probability of any step.
    pub min_top1: f32,
    /// Share of steps whose top-1 probability is below [`LOW_TOP1`].
    pub low_fraction: f32,
}

/// Running totals for one generation.
#[derive(Debug, Clone, Default)]
pub struct ConfidenceTracker {
    steps: u32,
    sum: f64,
    min: f32,
    low: u32,
}

/// Top-1 softmax probability of `logits` at temperature 1: `1 / sum(exp(l - max))`. `None` if no finite logit.
pub fn top1_probability(logits: &[f32]) -> Option<f32> {
    let max = logits.iter().copied().filter(|v| v.is_finite()).fold(f32::NEG_INFINITY, f32::max);
    if !max.is_finite() {
        return None;
    }
    // SECURITY: non-finite entries contribute nothing (CWE-754); the sum is at least 1 (the max itself).
    let sum: f64 = logits
        .iter()
        .filter(|v| v.is_finite())
        .map(|&v| ((v - max) as f64).exp())
        .sum();
    Some((1.0 / sum) as f32)
}

impl ConfidenceTracker {
    /// Adds one sampled step's raw logits.
    pub fn observe(&mut self, logits: &[f32]) {
        let Some(p) = top1_probability(logits) else { return };
        if self.steps == 0 || p < self.min {
            self.min = p;
        }
        self.steps = self.steps.saturating_add(1);
        self.sum += p as f64;
        if p < LOW_TOP1 {
            self.low = self.low.saturating_add(1);
        }
    }

    /// The summary, or `None` when no step was observed.
    pub fn report(&self) -> Option<ConfidenceReport> {
        (self.steps > 0).then(|| ConfidenceReport {
            steps: self.steps,
            mean_top1: (self.sum / self.steps as f64) as f32,
            min_top1: self.min,
            low_fraction: self.low as f32 / self.steps as f32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top1_matches_softmax_and_ignores_non_finite() {
        let l = [2.0f32, 1.0, 0.0];
        let e: Vec<f64> = l.iter().map(|v| (*v as f64).exp()).collect();
        let want = (e[0] / e.iter().sum::<f64>()) as f32;
        assert!((top1_probability(&l).unwrap() - want).abs() < 1e-6);
        assert!((top1_probability(&[f32::NAN, 3.0, 3.0]).unwrap() - 0.5).abs() < 1e-6);
        assert_eq!(top1_probability(&[f32::NAN, f32::INFINITY]), None);
        assert_eq!(top1_probability(&[]), None);
    }

    #[test]
    fn report_summarises_steps() {
        let mut t = ConfidenceTracker::default();
        assert!(t.report().is_none());
        t.observe(&[10.0, 0.0]); // ~1.0
        t.observe(&[0.0, 0.0]); // 0.5
        t.observe(&[0.0, 0.0, 0.0, 0.0]); // 0.25
        let r = t.report().unwrap();
        assert_eq!(r.steps, 3);
        assert!((r.min_top1 - 0.25).abs() < 1e-6);
        assert!((r.low_fraction - 1.0 / 3.0).abs() < 1e-6);
        assert!((r.mean_top1 - (0.99995 + 0.5 + 0.25) / 3.0).abs() < 1e-3);
    }
}
