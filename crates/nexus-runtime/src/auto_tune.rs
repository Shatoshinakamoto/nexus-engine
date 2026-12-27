//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! =============================================================================
//! File: crates/nexus-runtime/src/auto_tune.rs
//! Purpose: per-model automatic choice of training settings (learning rate,
//!          LoRA rank, alpha) that keeps improving over time. Each model keeps
//!          its own profile; every training run is one trial; the tuner says
//!          what to try next and learns from the outcome:
//!            1. probe  - a learning-rate sweep, low to high, log-spaced, that
//!                        stops early at the first rate that diverges or
//!                        breaks the norm cap;
//!            2. refine - half-steps on both sides of the best rate;
//!            3. exploit / explore - the best setting, with a neighbour tried
//!                        every few runs (rate up or down, rank up or down),
//!                        so the profile follows data and model drift.
//!          A per-model "norm per (rate x step)" estimate and a rate ceiling
//!          keep later runs under the relative-norm cap (measured need:
//!          DeepSeek-Coder-V2-Lite crossed 5 % at lr 1e-3 x 16 steps).
//! Inputs:  trial outcomes from a trainer (losses on held-out data, the
//!          largest relative weight change); a profile file the runtime wrote.
//! Outputs: the next `Choice`; the updated profile (JSON, in the model's
//!          state folder).
//! Trust boundaries: the profile file is local state but is parsed as
//!          untrusted input: unknown fields are refused, every number is
//!          range-checked and clamped to the search space on load (CWE-20),
//!          and the trial history is capped (CWE-400). The tuner never widens
//!          the search space past the prior, so a tampered profile cannot ask
//!          for a learning rate or rank outside the safe range.
//! Security controls: CWE-20 (validation and clamping), CWE-400 / CWE-770
//!          (bounded history), NIST SI-10 (input validation), NTD-07 growth
//!          caps unchanged (the tuner only chooses settings; the trainer still
//!          enforces every cap and the verifier the norm cap).
//! Dependencies: serde / serde_json (already in the workspace). No new crate.
//!          Deterministic: no randomness, so runs are reproducible.
//! =============================================================================

use serde::{Deserialize, Serialize};

/// Most trials kept in a profile (oldest dropped first; CWE-400).
pub const MAX_TRIALS: usize = 64;
/// Profile format version.
pub const PROFILE_VERSION: u32 = 1;
/// Explore a neighbour every this many runs once the profile is tuned.
pub const EXPLORE_EVERY: u32 = 4;
/// Fraction of the norm cap the tuner aims to stay under.
pub const NORM_MARGIN: f64 = 0.8;
/// Neighbour factor for the learning rate in the explore phase.
const LR_STEP: f64 = 1.5;
/// Recent trials averaged per setting (data drift: old results fade out).
const RECENT: usize = 3;

/// What is trained. Sets the prior search space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelKind {
    /// Native CPU MLP LoRA (passive trainer today).
    MlpLora,
    /// LoRA on a transformer LLM (native `train-lora`).
    LlmLora,
}

/// The search space. Derived from the prior; never widened by a profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Space {
    pub lr_min: f64,
    pub lr_max: f64,
    /// Ranks allowed, ascending.
    pub ranks: Vec<usize>,
    /// Rank used for the probe and as the starting point.
    pub default_rank: usize,
    /// Alpha = `alpha_per_rank` x rank (keeps `alpha / r` fixed, so the rate
    /// is the one step-size knob).
    pub alpha_per_rank: f64,
    /// Learning rates in the probe sweep.
    pub probe_points: usize,
}

/// The prior search space for a model kind and size (billions of parameters).
///
/// LLM ranges follow common LoRA practice and our measurements: larger models
/// take smaller rates (DeepSeek-Coder-V2-Lite, 16B MoE, crossed the 5 % norm
/// cap at 1e-3 x 16 steps, so 16B+ starts at 5e-4).
pub fn prior(kind: ModelKind, params_b: f64) -> Space {
    match kind {
        ModelKind::MlpLora => Space {
            // Measured 2026-12-01: the passive toy MLP already moves 33 % of
            // its weight norm at lr 1e-3 x 40 steps, so the sweep starts lower.
            lr_min: 1e-4,
            lr_max: 0.3,
            ranks: vec![2, 4, 8, 16],
            default_rank: 4,
            alpha_per_rank: 2.0,
            probe_points: 7,
        },
        ModelKind::LlmLora => {
            let lr_max = if !(params_b.is_finite()) || params_b >= 16.0 {
                5e-4
            } else if params_b >= 3.0 {
                1e-3
            } else {
                2e-3
            };
            Space {
                lr_min: lr_max / 50.0,
                lr_max,
                ranks: vec![4, 8, 16, 32],
                default_rank: 8,
                alpha_per_rank: 2.0,
                probe_points: 5,
            }
        }
    }
}

/// One setting to train with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub lr: f64,
    pub rank: usize,
    pub alpha: f64,
    /// `probe`, `refine`, `exploit` or `explore`.
    pub phase: String,
}

/// How a trial ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Held-out loss went down.
    Improved,
    /// Trained fine but held-out loss did not go down.
    NoGain,
    /// Loss became non-finite or grew a lot: the rate is too high.
    Diverged,
    /// The change was larger than the norm cap allows.
    NormTooLarge,
    /// The run failed or was stopped for another reason (not the setting's fault).
    Interrupted,
}

/// A finished trial, as the trainer reports it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    pub lr: f64,
    pub rank: usize,
    pub alpha: f64,
    /// Optimiser steps taken.
    pub steps: u64,
    /// Held-out loss of the starting point (base or best generation).
    pub loss_before: f64,
    /// Held-out loss after training.
    pub loss_after: f64,
    /// Largest `||(alpha/r)·B·A|| / ||W||` over the targets.
    pub max_rel_norm: f64,
    pub outcome: Outcome,
    /// Unix seconds.
    pub at: i64,
}

impl Trial {
    /// Relative held-out gain; `None` when the trial says nothing about the
    /// setting (interrupted).
    pub fn score(&self) -> Option<f64> {
        match self.outcome {
            Outcome::Interrupted => None,
            Outcome::Diverged | Outcome::NormTooLarge => Some(-1.0),
            _ if !(self.loss_before.is_finite() && self.loss_after.is_finite()) => Some(-1.0),
            _ if self.loss_before <= 0.0 => Some(0.0),
            _ => Some((self.loss_before - self.loss_after) / self.loss_before),
        }
    }

    /// Classifies a trial from its numbers (helper for trainers).
    pub fn classify(
        loss_before: f64,
        loss_after: f64,
        max_rel_norm: f64,
        norm_cap: f64,
    ) -> Outcome {
        if !loss_after.is_finite() || !max_rel_norm.is_finite() {
            return Outcome::Diverged;
        }
        if loss_before.is_finite() && loss_after > loss_before * 1.5 {
            return Outcome::Diverged;
        }
        if max_rel_norm > norm_cap {
            return Outcome::NormTooLarge;
        }
        if loss_before.is_finite() && loss_after < loss_before {
            Outcome::Improved
        } else {
            Outcome::NoGain
        }
    }
}

/// A model's tuning profile (`tune.json` in its state folder).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub v: u32,
    pub kind: ModelKind,
    /// SHA-256 of the base the profile was learned on; a new base resets it.
    pub base_sha256: String,
    pub space: Space,
    /// Highest rate known not to diverge or break the norm cap (x 0.7 margin).
    pub lr_ceiling: Option<f64>,
    /// Largest `max_rel_norm / (lr x steps)` seen: the norm-growth estimate.
    pub norm_per_lr_step: Option<f64>,
    /// Runs since the last explore step.
    pub since_explore: u32,
    /// Which neighbour the next explore step tries (cycles 0..4).
    pub explore_turn: u32,
    pub trials: Vec<Trial>,
}

fn round_sig(x: f64) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let p = 10f64.powi(2 - x.abs().log10().floor() as i32);
    (x * p).round() / p
}

fn same_lr(a: f64, b: f64) -> bool {
    (a / b - 1.0).abs() < 0.02
}

impl Profile {
    /// A new profile with the prior for `kind` and size.
    pub fn new(kind: ModelKind, params_b: f64, base_sha256: &str) -> Self {
        Self {
            v: PROFILE_VERSION,
            kind,
            base_sha256: base_sha256.to_string(),
            space: prior(kind, params_b),
            lr_ceiling: None,
            norm_per_lr_step: None,
            since_explore: 0,
            explore_turn: 0,
            trials: Vec::new(),
        }
    }

    /// Parses a stored profile.
    ///
    /// # Security
    /// Unknown fields are refused; the space must sit inside the prior for
    /// the kind (a tampered file cannot widen it); trials outside the space
    /// or with non-finite settings are dropped; history is capped (CWE-20,
    /// CWE-400).
    pub fn from_json(text: &str, params_b: f64) -> Result<Self, String> {
        let mut p: Profile = serde_json::from_str(text)
            .map_err(|_| "the tuning profile is not valid".to_string())?;
        if p.v != PROFILE_VERSION {
            return Err("the tuning profile has an unknown version".into());
        }
        let prior = prior(p.kind, params_b);
        // SECURITY: never trust a stored space; use the prior (NIST SI-10).
        p.space = prior;
        let s = p.space.clone();
        p.trials.retain(|t| {
            t.lr.is_finite()
                && t.lr >= s.lr_min * 0.999
                && t.lr <= s.lr_max * 1.001
                && s.ranks.contains(&t.rank)
                && t.alpha.is_finite()
                && t.alpha > 0.0
                && t.max_rel_norm.is_finite()
                && t.max_rel_norm >= 0.0
        });
        if p.trials.len() > MAX_TRIALS {
            let cut = p.trials.len() - MAX_TRIALS;
            p.trials.drain(..cut);
        }
        p.lr_ceiling = p
            .lr_ceiling
            .filter(|c| c.is_finite() && *c > 0.0)
            .map(|c| c.min(s.lr_max));
        p.norm_per_lr_step = p.norm_per_lr_step.filter(|k| k.is_finite() && *k > 0.0);
        p.explore_turn %= 4;
        p.since_explore = p.since_explore.min(EXPLORE_EVERY);
        Ok(p)
    }

    /// The probe's learning rates, low to high, log-spaced over the space.
    pub fn probe_grid(&self) -> Vec<f64> {
        let s = &self.space;
        let n = s.probe_points.max(2);
        (0..n)
            .map(|i| {
                let t = i as f64 / (n - 1) as f64;
                round_sig(s.lr_min * (s.lr_max / s.lr_min).powf(t))
            })
            .collect()
    }

    /// Highest rate allowed for a run of `steps` steps under `norm_cap`.
    pub fn lr_limit(&self, steps: Option<u64>, norm_cap: f64) -> f64 {
        let mut lim = self.space.lr_max;
        if let Some(c) = self.lr_ceiling {
            lim = lim.min(c);
        }
        if let (Some(k), Some(st)) = (self.norm_per_lr_step, steps) {
            if st > 0 && norm_cap > 0.0 {
                // The change grows about linearly with rate x steps.
                lim = lim.min(norm_cap * NORM_MARGIN / (k * st as f64));
            }
        }
        lim.max(self.space.lr_min)
    }

    fn alpha_for(&self, rank: usize) -> f64 {
        self.space.alpha_per_rank * rank as f64
    }

    fn tried(&self, lr: f64, rank: usize) -> bool {
        self.trials
            .iter()
            .any(|t| t.rank == rank && same_lr(t.lr, lr) && t.outcome != Outcome::Interrupted)
    }

    /// Mean score of the last few trials of a setting.
    fn setting_score(&self, lr: f64, rank: usize) -> Option<f64> {
        let v: Vec<f64> = self
            .trials
            .iter()
            .rev()
            .filter(|t| t.rank == rank && same_lr(t.lr, lr))
            .filter_map(Trial::score)
            .take(RECENT)
            .collect();
        (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
    }

    /// The best setting so far: highest recent mean score, under the limit.
    pub fn best(&self, limit: f64) -> Option<(f64, usize, f64)> {
        let mut best: Option<(f64, usize, f64)> = None;
        for t in &self.trials {
            if t.lr > limit * 1.001 {
                continue;
            }
            if let Some(s) = self.setting_score(t.lr, t.rank) {
                if s > 0.0 && best.is_none_or(|b| s > b.2) {
                    best = Some((t.lr, t.rank, s));
                }
            }
        }
        best
    }

    fn choice(&self, lr: f64, rank: usize, phase: &str) -> Choice {
        Choice {
            lr: round_sig(lr),
            rank,
            alpha: self.alpha_for(rank),
            phase: phase.to_string(),
        }
    }

    /// What to train with next.
    ///
    /// `steps` is the expected optimiser steps of the next run (for the norm
    /// limit), `norm_cap` the relative-norm cap the result must meet.
    pub fn next(&self, steps: Option<u64>, norm_cap: f64) -> Choice {
        let limit = self.lr_limit(steps, norm_cap);
        let r0 = self.space.default_rank;
        // 1. Probe: low to high; stop at the first rate that failed.
        let failed_at = self
            .trials
            .iter()
            .filter(|t| matches!(t.outcome, Outcome::Diverged | Outcome::NormTooLarge))
            .map(|t| t.lr)
            .fold(f64::INFINITY, f64::min);
        for lr in self.probe_grid() {
            if lr >= failed_at * 0.999 {
                break;
            }
            if lr > limit * 1.001 {
                // The norm limit of this run length falls between two probe rates: try the highest rate it allows
                // instead of repeating the run before.
                if limit > self.space.lr_min * 1.02
                    && limit < failed_at * 0.999
                    && !self.tried(limit, r0)
                {
                    return self.choice(limit, r0, "probe");
                }
                break;
            }
            if !self.tried(lr, r0) {
                return self.choice(lr, r0, "probe");
            }
        }
        let Some((blr, brank, _)) = self.best(limit) else {
            // Nothing helped yet: the lowest rate is the safest retry.
            let lr = self
                .trials
                .iter()
                .filter(|t| t.score().is_some_and(|s| s >= 0.0))
                .map(|t| t.lr)
                .fold(f64::INFINITY, f64::min);
            let lr = if lr.is_finite() {
                lr
            } else {
                self.space.lr_min
            };
            return self.choice(lr.min(limit), r0, "probe");
        };
        // 2. Refine: half-steps (in log space) around the best probe rate.
        let grid = self.probe_grid();
        let half = (grid[1] / grid[0]).sqrt();
        for lr in [blr * half, blr / half] {
            let lr = round_sig(lr);
            if lr <= limit * 1.001
                && lr >= self.space.lr_min * 0.999
                && lr < failed_at * 0.999
                && !self.tried(lr, brank)
            {
                return self.choice(lr, brank, "refine");
            }
        }
        // 3. Exploit, with a neighbour every few runs.
        if self.since_explore + 1 >= EXPLORE_EVERY {
            let ranks = &self.space.ranks;
            let ri = ranks.iter().position(|r| *r == brank).unwrap_or(0);
            for k in 0..4 {
                let cand = match (self.explore_turn + k) % 4 {
                    0 => Some((blr * LR_STEP, brank)),
                    1 => Some((blr / LR_STEP, brank)),
                    2 => ranks.get(ri + 1).map(|r| (blr, *r)),
                    _ => ri
                        .checked_sub(1)
                        .and_then(|i| ranks.get(i))
                        .map(|r| (blr, *r)),
                };
                if let Some((lr, rank)) = cand {
                    if lr <= limit * 1.001
                        && lr >= self.space.lr_min * 0.999
                        && lr < failed_at * 0.999
                    {
                        return self.choice(lr, rank, "explore");
                    }
                }
            }
        }
        self.choice(blr, brank, "exploit")
    }

    /// Records a finished trial and updates the ceiling, norm estimate and
    /// explore counter.
    pub fn record(&mut self, t: Trial) {
        if !(t.lr.is_finite() && t.lr > 0.0) {
            return;
        }
        if matches!(t.outcome, Outcome::Diverged | Outcome::NormTooLarge) {
            let c = t.lr * 0.7;
            self.lr_ceiling = Some(self.lr_ceiling.map_or(c, |x| x.min(c)));
        }
        if t.steps > 0 && t.max_rel_norm.is_finite() && t.max_rel_norm > 0.0 {
            let k = t.max_rel_norm / (t.lr * t.steps as f64);
            if k.is_finite() {
                self.norm_per_lr_step = Some(self.norm_per_lr_step.map_or(k, |x| x.max(k)));
            }
        }
        let limit = self.lr_limit(None, f64::INFINITY);
        let tuned = self.best(limit).is_some();
        if tuned {
            if self.since_explore + 1 >= EXPLORE_EVERY {
                self.since_explore = 0;
                self.explore_turn = (self.explore_turn + 1) % 4;
            } else {
                self.since_explore += 1;
            }
        }
        self.trials.push(t);
        if self.trials.len() > MAX_TRIALS {
            self.trials.remove(0);
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic model: gain peaks at `opt` (log-parabola), the change grows
    /// as `k x lr x steps`, rates above `div` diverge.
    fn simulate(
        p: &mut Profile,
        opt: f64,
        k: f64,
        div: f64,
        steps: u64,
        cap: f64,
        runs: usize,
    ) -> Vec<Choice> {
        let mut seen = Vec::new();
        for i in 0..runs {
            let c = p.next(Some(steps), cap);
            let norm = k * c.lr * steps as f64;
            let d = (c.lr / opt).ln();
            let rank_bonus = if c.rank == 8 { 0.01 } else { 0.0 };
            let after = if c.lr > div {
                f64::NAN
            } else {
                1.0 - (0.3 - 0.05 * d * d + rank_bonus).max(-0.2)
            };
            let outcome = Trial::classify(1.0, after, norm, cap);
            p.record(Trial {
                lr: c.lr,
                rank: c.rank,
                alpha: c.alpha,
                steps,
                loss_before: 1.0,
                loss_after: after,
                max_rel_norm: norm,
                outcome,
                at: i as i64,
            });
            seen.push(c);
        }
        seen
    }

    #[test]
    fn finds_the_best_rate_and_keeps_it_while_exploring_neighbours() {
        let mut p = Profile::new(ModelKind::MlpLora, 0.0, "aa");
        let seen = simulate(&mut p, 0.03, 1e-3, 1.0, 100, 1.0, 30);
        let (lr, _, _) = p.best(1.0).unwrap();
        assert!((lr / 0.03).ln().abs() < 0.5, "best lr {lr}");
        // Probe first, then refine, then mostly exploit.
        assert_eq!(seen[0].phase, "probe");
        let late: Vec<&str> = seen[20..].iter().map(|c| c.phase.as_str()).collect();
        assert!(
            late.iter().filter(|p| **p == "exploit").count() >= 5,
            "{late:?}"
        );
        assert!(late.contains(&"explore"), "{late:?}");
    }

    #[test]
    fn the_norm_cap_bounds_the_rate_like_the_deepseek_measurement() {
        // DeepSeek-Coder-V2-Lite: 5 % cap crossed at lr 1e-3 x 16 steps.
        let mut p = Profile::new(ModelKind::LlmLora, 16.0, "bb");
        assert_eq!(p.space.lr_max, 5e-4);
        let k = 0.06 / (1e-3 * 16.0);
        simulate(&mut p, 4e-4, k, 1.0, 16, 0.05, 12);
        // After learning k, no choice for 16 steps exceeds the cap with margin.
        let c = p.next(Some(16), 0.05);
        assert!(
            k * c.lr * 16.0 <= 0.05 * NORM_MARGIN * 1.01,
            "lr {} norm {}",
            c.lr,
            k * c.lr * 16.0
        );
        // Once the norm bound is below the prior's ceiling, twice the steps
        // halves the allowed rate.
        let l32 = p.lr_limit(Some(32), 0.05);
        let l64 = p.lr_limit(Some(64), 0.05);
        assert!(
            l32 < 5e-4 && (l64 / (l32 / 2.0) - 1.0).abs() < 0.01,
            "{l32} {l64}"
        );
    }

    #[test]
    fn a_norm_limit_between_two_probe_rates_is_tried_instead_of_repeating_a_run() {
        let mut p = Profile::new(ModelKind::LlmLora, 16.0, "ff");
        let k = 0.06 / (1e-3 * 16.0);
        let seen = simulate(&mut p, 4e-4, k, 1.0, 64, 0.05, 6);
        // Before: the probe stopped below the limit and the same rate ran again and again.
        for (i, c) in seen.iter().enumerate().skip(1) {
            assert!(
                !(c.lr == seen[i - 1].lr && c.rank == seen[i - 1].rank && c.phase == "probe"),
                "run {i} repeats the one before: {seen:?}"
            );
        }
        let limit = p.lr_limit(Some(64), 0.05);
        assert!(
            seen.iter().any(|c| (c.lr / limit - 1.0).abs() < 0.05),
            "the highest allowed rate {limit} was never tried: {seen:?}"
        );
    }

    #[test]
    fn a_diverging_rate_stops_the_probe_and_sets_a_ceiling() {
        let mut p = Profile::new(ModelKind::MlpLora, 0.0, "cc");
        let seen = simulate(&mut p, 0.01, 1e-4, 0.05, 50, 10.0, 20);
        // The first failing probe rate (0.096) sets a ceiling below it, and
        // nothing at or above the failure is tried again.
        let ceiling = p.lr_ceiling.unwrap();
        assert!(ceiling < 0.096, "{ceiling}");
        let first = seen.iter().position(|c| c.lr > 0.05).unwrap();
        assert!(
            seen[first + 1..].iter().all(|c| c.lr <= ceiling * 1.001),
            "{seen:?}"
        );
    }

    #[test]
    fn interrupted_runs_do_not_count_and_retry_the_same_setting() {
        let mut p = Profile::new(ModelKind::MlpLora, 0.0, "dd");
        let c = p.next(None, 1.0);
        p.record(Trial {
            lr: c.lr,
            rank: c.rank,
            alpha: c.alpha,
            steps: 0,
            loss_before: 1.0,
            loss_after: 1.0,
            max_rel_norm: 0.0,
            outcome: Outcome::Interrupted,
            at: 0,
        });
        assert_eq!(p.next(None, 1.0), c);
    }

    #[test]
    fn a_tampered_profile_cannot_widen_the_space_or_grow_unbounded() {
        let mut p = Profile::new(ModelKind::LlmLora, 70.0, "ee");
        p.space.lr_max = 1.0;
        p.space.ranks = vec![4096];
        for i in 0..200 {
            p.trials.push(Trial {
                lr: 1e-4,
                rank: 8,
                alpha: 16.0,
                steps: 10,
                loss_before: 1.0,
                loss_after: 0.9,
                max_rel_norm: 0.01,
                outcome: Outcome::Improved,
                at: i,
            });
        }
        p.trials.push(Trial {
            lr: 0.9,
            rank: 4096,
            alpha: 1.0,
            steps: 1,
            loss_before: 1.0,
            loss_after: 0.1,
            max_rel_norm: 0.0,
            outcome: Outcome::Improved,
            at: 999,
        });
        p.lr_ceiling = Some(f64::NAN);
        let text = serde_json::to_string(&p).unwrap();
        let q = Profile::from_json(&text, 70.0).unwrap();
        assert_eq!(q.space, prior(ModelKind::LlmLora, 70.0));
        assert!(q.trials.len() <= MAX_TRIALS);
        assert!(q.trials.iter().all(|t| t.rank == 8 && t.lr <= 5e-4));
        assert!(q.lr_ceiling.is_none());
        let c = q.next(Some(10), 0.05);
        assert!(c.lr <= 5e-4 && q.space.ranks.contains(&c.rank));
        // Unknown fields and junk are refused.
        assert!(Profile::from_json(&text.replacen("{", "{\"evil\":1,", 1), 70.0).is_err());
        assert!(Profile::from_json("not json", 1.0).is_err());
    }

    #[test]
    fn priors_scale_with_model_size_and_choices_are_deterministic() {
        assert_eq!(prior(ModelKind::LlmLora, 0.5).lr_max, 2e-3);
        assert_eq!(prior(ModelKind::LlmLora, 7.0).lr_max, 1e-3);
        assert_eq!(prior(ModelKind::LlmLora, 671.0).lr_max, 5e-4);
        let mut a = Profile::new(ModelKind::MlpLora, 0.0, "ff");
        let mut b = a.clone();
        assert_eq!(
            simulate(&mut a, 0.02, 1e-3, 1.0, 40, 1.0, 15),
            simulate(&mut b, 0.02, 1e-3, 1.0, 40, 1.0, 15)
        );
        let g = a.probe_grid();
        assert!(g.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(g.len(), 7);
    }
}
