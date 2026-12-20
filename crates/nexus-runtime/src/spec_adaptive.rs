//! RTM-6: choose the prompt-lookup draft length per round from live acceptance and measured pass cost.
//!
//! Purpose: a fixed draft length `k` is a guess. The best `k` maximises tokens per unit time,
//! `E[A(k)] / c(k + 1)`, where `E[A(k)] = (1 - a^(k+1)) / (1 - a)` is the expected number of tokens a
//! round yields when each draft is accepted with probability `a`, and `c(W)` is the time of one
//! verification pass over `W` tokens. This tuner estimates `a` from the session's own accepted /
//! proposed counts (decayed, so it follows the text) and `c(W)` from the measured wall time between
//! planning a round and completing it, per width. Widths not yet measured are interpolated from
//! measured ones or, before any measurement, from a prior slope (`c(W) = c(1) * (1 + 0.1 (W - 1))`,
//! close to the measured cost of batched passes after the RTM-6 kernel).
//!
//! When the lookup matched, the caller keeps at least one draft even if `choose` returns 0, so the
//! acceptance estimate keeps learning instead of locking in at zero drafts.
//!
//! Output is unchanged: the tuner only shortens a proposal, and drafts are verified greedily.
//!
//! Setting: opt-in, `NEXUS_SPEC_ADAPTIVE=1` (with `NEXUS_SPECULATIVE=prompt-lookup`); `NEXUS_SPEC_DRAFT`
//! stays the upper bound.
//! Security: pure arithmetic on bounded counters and timings (no allocation per round, CWE-400);
//! widths are clamped to the table (CWE-129); one environment variable compared with `1`/`on`/`true`
//! (CWE-20). Removable: delete this file, its `mod` line and the marked lines in `engine.rs`.

use std::time::Instant;

/// Widest verification pass the cost table tracks (draft length 63 plus the sampled token).
pub const MAX_WIDTH: usize = 64;
/// Measured pass time in ms per width (index = width; 0 = not measured). RTM-6 (2026-12-12): the engine keeps one
/// table per loaded model, so a new session starts from the widths earlier sessions measured instead of the prior.
pub type CostTable = [f64; MAX_WIDTH + 1];

/// Weight of a new observation in the decayed estimates.
const DECAY: f64 = 0.25;
/// Prior relative cost per extra token in a pass, used until widths are measured.
const PRIOR_SLOPE: f64 = 0.1;

/// Whether adaptive draft length is enabled (default no).
pub fn enabled() -> bool {
    matches!(
        std::env::var("NEXUS_SPEC_ADAPTIVE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true"
    )
}

/// Per-session draft-length chooser (see the module docs).
#[derive(Debug, Clone)]
pub struct DraftTuner {
    /// Decayed accepted / proposed draft counts (start at a weak 50 % prior).
    acc: f64,
    prop: f64,
    /// Decayed pass time in ms per width (index = width); 0 = not measured.
    cost: [f64; MAX_WIDTH + 1],
    /// Start time and width of the round in flight.
    in_flight: Option<(Instant, usize)>,
}

impl Default for DraftTuner {
    fn default() -> Self {
        Self::new()
    }
}

impl DraftTuner {
    /// New tuner with a weak prior (acceptance 0.5 over 2 drafts) and no measured costs.
    pub fn new() -> Self {
        Self {
            acc: 1.0,
            prop: 2.0,
            cost: [0.0; MAX_WIDTH + 1],
            in_flight: None,
        }
    }

    /// New tuner seeded with a model's shared cost table (RTM-6). Only finite, positive, bounded entries are taken
    /// (SECURITY: CWE-20, a corrupt entry falls back to the prior); acceptance starts at the weak prior.
    pub fn with_costs(table: &CostTable) -> Self {
        let mut t = Self::new();
        for (w, &ms) in table.iter().enumerate().skip(1) {
            if ms.is_finite() && ms > 0.0 && ms < 600_000.0 {
                t.cost[w] = ms;
            }
        }
        t
    }

    /// This session's measured cost table (0 = width not measured).
    pub fn costs(&self) -> CostTable {
        self.cost
    }

    /// Copies this session's measured widths into a model's shared table (latest measurement wins per width).
    pub fn publish(&self, shared: &mut CostTable) {
        for (w, &ms) in self.cost.iter().enumerate().skip(1) {
            if ms > 0.0 {
                shared[w] = ms;
            }
        }
    }

    /// Current acceptance estimate, clamped to `[0.01, 0.99]`.
    pub fn alpha(&self) -> f64 {
        (self.acc / self.prop.max(1e-9)).clamp(0.01, 0.99)
    }

    /// Estimated pass time for width `w` (relative units when nothing is measured).
    pub fn cost(&self, w: usize) -> f64 {
        let w = w.clamp(1, MAX_WIDTH);
        if self.cost[w] > 0.0 {
            return self.cost[w];
        }
        // Nearest measured widths below and above.
        let lo = (1..w).rev().find(|&i| self.cost[i] > 0.0);
        let hi = (w + 1..=MAX_WIDTH).find(|&i| self.cost[i] > 0.0);
        match (lo, hi) {
            (Some(l), Some(h)) => {
                let t = (w - l) as f64 / (h - l) as f64;
                self.cost[l] + t * (self.cost[h] - self.cost[l])
            }
            // Extrapolate from one side with the prior slope.
            (Some(l), None) => {
                self.cost[l] * (1.0 + PRIOR_SLOPE * (w - 1) as f64)
                    / (1.0 + PRIOR_SLOPE * (l - 1) as f64)
            }
            (None, Some(h)) => {
                self.cost[h] * (1.0 + PRIOR_SLOPE * (w - 1) as f64)
                    / (1.0 + PRIOR_SLOPE * (h - 1) as f64)
            }
            (None, None) => 1.0 + PRIOR_SLOPE * (w - 1) as f64,
        }
    }

    /// Expected tokens per round with `k` drafts at acceptance `a` (the sampled token counts as one).
    pub fn expected_tokens(a: f64, k: usize) -> f64 {
        (1.0 - a.powi(k as i32 + 1)) / (1.0 - a)
    }

    /// The draft length in `0..=max_k` with the most expected tokens per unit of pass time.
    pub fn choose(&self, max_k: usize) -> usize {
        let max_k = max_k.min(MAX_WIDTH - 1);
        let a = self.alpha();
        let mut best = (0usize, 1.0 / self.cost(1));
        for k in 1..=max_k {
            let rate = Self::expected_tokens(a, k) / self.cost(k + 1);
            if rate > best.1 {
                best = (k, rate);
            }
        }
        best.0
    }

    /// Call when a round of `width` tokens (sampled token plus drafts) has been planned.
    pub fn on_plan(&mut self, width: usize) {
        self.in_flight = Some((Instant::now(), width.clamp(1, MAX_WIDTH)));
    }

    /// Call when the round completed with `accepted` of `proposed` drafts accepted.
    pub fn on_complete(&mut self, proposed: usize, accepted: usize) {
        if let Some((t0, w)) = self.in_flight.take() {
            let ms = t0.elapsed().as_secs_f64() * 1e3;
            let c = &mut self.cost[w];
            *c = if *c > 0.0 {
                (1.0 - DECAY) * *c + DECAY * ms
            } else {
                ms
            };
        }
        if proposed > 0 {
            self.acc = (1.0 - DECAY) * self.acc + DECAY * accepted.min(proposed) as f64;
            self.prop = (1.0 - DECAY) * self.prop + DECAY * proposed as f64;
        }
    }

    /// Test hook: sets a measured cost for width `w`.
    #[cfg(test)]
    fn set_cost(&mut self, w: usize, ms: f64) {
        self.cost[w] = ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seeded_tuner_starts_from_measured_costs_and_publishes_back() {
        let mut shared: CostTable = [0.0; MAX_WIDTH + 1];
        let mut a = DraftTuner::new();
        for w in 1..=9 {
            a.set_cost(w, 10.0 * w as f64);
        }
        a.publish(&mut shared);
        assert_eq!(shared[5], 50.0);
        let b = DraftTuner::with_costs(&shared);
        // Costly widths are known from the first round: with acceptance at the prior, no drafts pay off.
        assert_eq!(b.cost(5), 50.0);
        assert_eq!(
            b.choose(8),
            DraftTuner {
                acc: 1.0,
                prop: 2.0,
                cost: shared,
                in_flight: None
            }
            .choose(8)
        );
        let unseeded = DraftTuner::new();
        assert_ne!(unseeded.cost(5), 50.0);
        // SECURITY: corrupt entries are ignored, not trusted.
        let mut bad: CostTable = [0.0; MAX_WIDTH + 1];
        bad[2] = f64::NAN;
        bad[3] = -1.0;
        bad[4] = f64::INFINITY;
        let c = DraftTuner::with_costs(&bad);
        assert!(c.costs().iter().all(|&x| x == 0.0));
    }

    #[test]
    fn expected_tokens_formula() {
        assert!((DraftTuner::expected_tokens(0.5, 0) - 1.0).abs() < 1e-12);
        assert!((DraftTuner::expected_tokens(0.5, 1) - 1.5).abs() < 1e-12);
        assert!((DraftTuner::expected_tokens(0.5, 3) - 1.875).abs() < 1e-12);
    }

    #[test]
    fn high_acceptance_and_cheap_width_picks_long_drafts() {
        let mut t = DraftTuner::new();
        for _ in 0..20 {
            t.acc = 0.95 * 8.0;
            t.prop = 8.0;
        }
        for w in 1..=9 {
            t.set_cost(w, 10.0 + 0.5 * (w - 1) as f64);
        }
        assert_eq!(t.choose(8), 8);
    }

    #[test]
    fn low_acceptance_or_costly_width_picks_short_or_none() {
        let mut t = DraftTuner::new();
        t.acc = 0.05;
        t.prop = 1.0;
        for w in 1..=9 {
            t.set_cost(w, 10.0 * w as f64);
        }
        assert_eq!(t.choose(8), 0);
    }

    #[test]
    fn decayed_acceptance_follows_the_text() {
        let mut t = DraftTuner::new();
        for _ in 0..30 {
            t.on_complete(4, 4);
        }
        assert!(t.alpha() > 0.95);
        for _ in 0..30 {
            t.on_complete(4, 0);
        }
        assert!(t.alpha() < 0.05);
    }

    #[test]
    fn cost_interpolates_and_clamps() {
        let mut t = DraftTuner::new();
        t.set_cost(1, 10.0);
        t.set_cost(5, 18.0);
        assert!((t.cost(3) - 14.0).abs() < 1e-9);
        assert!(t.cost(1000) > 0.0);
        assert!(t.cost(0) == 10.0);
        // Widths are clamped, so a huge round cannot index outside the table.
        t.on_plan(10_000);
        t.on_complete(10_000, 20_000);
        assert!(t.alpha() <= 0.99);
    }
}
