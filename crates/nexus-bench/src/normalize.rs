// =============================================================================
// File: crates/nexus-bench/src/normalize.rs
// Purpose: level 1 of the scoring formula (plan row NBS-3, section 6.2): map any raw benchmark value to "gap closed"
//          g in [0, 1] between the benchmark's floor (a trivial system) and ceiling (best achievable).
// Inputs / trust boundaries: raw values from verified records (already finite-checked) and registry bounds.
// Outputs: g in [0, 1], never NaN.
// Security controls: CWE-20 / CWE-369 (non-finite inputs give 0, logs only of positive numbers, no division by a
//          zero range because the registry refuses floor == ceiling). NIST SI-10.
// Dependencies: none.
// =============================================================================

//! Gap-closed normalisation.

use crate::registry::{Benchmark, MetricKind};

fn clamp01(x: f64) -> f64 {
    if x.is_nan() {
        0.0
    } else {
        x.clamp(0.0, 1.0)
    }
}

/// Win probability of rating `r` against rating `a` on the Elo scale (400 points = 10:1 odds).
pub fn elo_win(r: f64, a: f64) -> f64 {
    1.0 / (1.0 + 10f64.powf((a - r) / 400.0))
}

/// Gap closed by raw value `r` on benchmark `b`.
///
/// - Accuracy and rating: `(r - floor) / (ceiling - floor)`.
/// - Error: `(ln floor - ln r) / (ln floor - ln ceiling)` (log scale; halving an error is equally hard anywhere).
/// - Elo: mean win probability against anchors at floor, middle and ceiling.
/// - Winrate: `2 * r` (0.5 against the reference = indistinguishable from it).
///
/// The result is clamped to `[0, 1]`; a non-finite or non-positive error value gives 0 or 1 as the bounds say.
pub fn gap_closed(b: &Benchmark, r: f64) -> f64 {
    if !r.is_finite() {
        return 0.0;
    }
    match b.metric {
        MetricKind::Accuracy | MetricKind::Rating => clamp01((r - b.floor) / (b.ceiling - b.floor)),
        MetricKind::Error => {
            // SECURITY: ln of a non-positive value is undefined; a perfect (zero) error closes the whole gap.
            if r <= b.ceiling {
                return 1.0;
            }
            clamp01((b.floor.ln() - r.ln()) / (b.floor.ln() - b.ceiling.ln()))
        }
        MetricKind::Elo => {
            let mid = (b.floor + b.ceiling) / 2.0;
            clamp01((elo_win(r, b.floor) + elo_win(r, mid) + elo_win(r, b.ceiling)) / 3.0)
        }
        MetricKind::Winrate => clamp01(2.0 * r),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Registry;

    #[test]
    fn accuracy_uses_the_chance_floor() {
        let r = Registry::builtin();
        let gpqa = r.get("gpqa-diamond").unwrap();
        // Same example as the Open LLM Leaderboard docs: 0.6 with a 0.25 floor -> 46.67 %.
        assert!((gap_closed(gpqa, 0.6) - 0.466_666_666).abs() < 1e-6);
        assert_eq!(gap_closed(gpqa, 0.2), 0.0);
        assert_eq!(gap_closed(gpqa, 1.2), 1.0);
        assert_eq!(gap_closed(gpqa, f64::NAN), 0.0);
    }

    #[test]
    fn error_metrics_are_log_scaled() {
        let r = Registry::builtin();
        let wer = r.get("librispeech-clean-wer").unwrap(); // floor 1.0, ceiling 0.015
        let a = gap_closed(wer, 0.08);
        let b = gap_closed(wer, 0.04);
        let c = gap_closed(wer, 0.02);
        // Halving the error always adds the same amount.
        assert!(((b - a) - (c - b)).abs() < 1e-9);
        assert_eq!(gap_closed(wer, 0.0), 1.0);
        assert_eq!(gap_closed(wer, 2.0), 0.0);
    }

    #[test]
    fn elo_and_winrate() {
        let r = Registry::builtin();
        let arena = r.get("lmarena-text").unwrap(); // anchors 1000, 1250, 1500
        let mid = gap_closed(arena, 1250.0);
        assert!((mid - 0.5).abs() < 1e-9);
        assert!(gap_closed(arena, 1400.0) > mid);
        let w = r.get("emergenttts-eval").unwrap();
        assert_eq!(gap_closed(w, 0.5), 1.0);
        assert!((gap_closed(w, 0.25) - 0.5).abs() < 1e-12);
    }
}
