// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/neuro_step_cache.rs
// Purpose: Neuro-Synaptic plan task NNS-7 (docs/roadmap/NEURO-SYNAPTIC-PLAN.md): a step cache for multi-step diffusion.
//          Neighbouring denoising steps predict very similar noise, so some steps can reuse the previous step's
//          guided noise prediction instead of running the U-Net again (the idea behind DeepCache 2023 and TeaCache
//          2024, applied here at the whole-U-Net level). Two policies:
//            - `every=<n>`: after the warm-up steps, run the U-Net on one step in `n` and reuse it for the others;
//            - `adaptive=<threshold>`: watch how much the prediction changed between the last two computed steps and
//              keep reusing while the estimated accumulated change stays under the threshold (at most
//              `MAX_CONSECUTIVE_SKIPS` in a row).
//          The first `WARMUP_STEPS` steps and the last step always run the U-Net (the early steps set the layout,
//          the last one the fine detail). Uses the pre-step `SkipHook` and the post-step `StepHook` of
//          `image_diffusion_sd.rs` (NRT-7).
// Inputs/Outputs: a setting string (`NEXUS_NNS_STEP_CACHE` or a caller), an `SdRequest` (validated again by the
//                 pipeline), noise predictions from the pipeline (in-process). Output: pixels and the skipped-step count.
// Trust Boundaries: the setting string is parsed against an allow-list grammar; nothing else crosses a boundary here.
// Security Controls:
//   - NNS-SR-1: off by default; an invalid setting leaves the cache off with one warning (NNS-SR-2, CWE-20).
//   - CWE-400: settings are bounded (`every` 2..=4, threshold 0.01..=1, input at most 32 bytes); only one previous
//     prediction is kept, as numbers, never prompts or pixels (CWE-200).
//   - The pipeline refuses a skip at step 0 and a replacement prediction of the wrong shape; this policy never asks
//     for either.
// Dependencies: candle (already used by the diffusion backend); no new crates.
// =============================================================================

use std::cell::RefCell;

use candle_core::Tensor;

use crate::image_diffusion_sd::{SdOutput, SdPipeline, SdRequest};

/// Steps at the start that always run the U-Net.
pub const WARMUP_STEPS: usize = 2;
/// Most steps in a row the adaptive policy may reuse.
pub const MAX_CONSECUTIVE_SKIPS: usize = 3;
/// Environment variable read by the image route.
pub const ENV_STEP_CACHE: &str = "NEXUS_NNS_STEP_CACHE";

/// How the step cache chooses which steps reuse the previous prediction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum StepCacheMode {
    /// Every step runs the U-Net (default).
    Off,
    /// After the warm-up, one step in `n` runs the U-Net (`2..=4`).
    Every(u32),
    /// Reuse while the estimated accumulated relative change stays under the threshold (`0.01..=1`).
    Adaptive(f32),
    /// NNS-7 part 2, DeepCache: after the warm-up, one step in `every` (`2..=5`) runs the whole U-Net and the others
    /// run only the outer `depth` (`1..=2`) blocks, reusing the deeper features of the last full step.
    Deep { every: u32, depth: u32 },
}

impl StepCacheMode {
    /// Parses `off`, empty, `every=<n>`, `adaptive=<threshold>`, `deep=<n>` or `deep=<n>:<depth>`.
    ///
    /// # Errors
    /// Any other text, input longer than 32 bytes, or a value out of range (CWE-20, CWE-400).
    pub fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        if t.len() > 32 {
            return Err("step cache setting is too long".into());
        }
        if t.is_empty() || t.eq_ignore_ascii_case("off") {
            return Ok(Self::Off);
        }
        let (k, v) = t
            .split_once('=')
            .ok_or("step cache must be off, every=<n> or adaptive=<threshold>")?;
        match k.trim().to_ascii_lowercase().as_str() {
            "every" => match v.trim().parse::<u32>() {
                Ok(n) if (2..=4).contains(&n) => Ok(Self::Every(n)),
                _ => Err("step cache every must be 2, 3 or 4".into()),
            },
            "adaptive" => match v.trim().parse::<f32>() {
                Ok(x) if x.is_finite() && (0.01..=1.0).contains(&x) => Ok(Self::Adaptive(x)),
                _ => Err("step cache adaptive threshold must be between 0.01 and 1".into()),
            },
            "deep" => {
                // SECURITY: both numbers are allow-listed ranges (CWE-20).
                let (n, d) = v.trim().split_once(':').unwrap_or((v.trim(), "1"));
                match (n.trim().parse::<u32>(), d.trim().parse::<u32>()) {
                    (Ok(n), Ok(d))
                        if (2..=5).contains(&n)
                            && (1..=crate::unet_deepcache::MAX_DEPTH as u32).contains(&d) =>
                    {
                        Ok(Self::Deep { every: n, depth: d })
                    }
                    _ => Err("step cache deep must be deep=<2..5> or deep=<2..5>:<1|2>".into()),
                }
            }
            _ => Err(
                "step cache must be off, every=<n>, adaptive=<threshold> or deep=<n>[:<depth>]"
                    .into(),
            ),
        }
    }

    /// Reads [`ENV_STEP_CACHE`]; an invalid value leaves the cache off with one warning (fail safe, NNS-SR-2).
    pub fn from_env() -> Self {
        match std::env::var(ENV_STEP_CACHE) {
            Ok(v) => Self::parse(&v).unwrap_or_else(|e| {
                eprintln!("[nexus-runtime] {ENV_STEP_CACHE} ignored, step cache stays off: {e}");
                Self::Off
            }),
            Err(_) => Self::Off,
        }
    }
}

/// Per-run state of the step cache. Feed it every step: [`Self::should_skip`] before the U-Net and
/// [`Self::observe`] with the prediction the step used.
#[derive(Debug)]
pub struct StepCache {
    mode: StepCacheMode,
    steps: usize,
    /// Prediction of the last step that ran the U-Net (flattened).
    last_fresh: Option<Vec<f32>>,
    /// Step index of `last_fresh`.
    last_fresh_step: usize,
    /// Estimated relative change per step, from the last two computed steps.
    rate: f32,
    /// Estimated change accumulated since the last computed step.
    accum: f32,
    /// Steps reused in a row.
    run: usize,
    /// Whether the current step was skipped (set by `should_skip`, read by `observe`).
    skipping: bool,
}

impl StepCache {
    /// New state for a run of `steps` steps.
    pub fn new(mode: StepCacheMode, steps: usize) -> Self {
        Self {
            mode,
            steps,
            last_fresh: None,
            last_fresh_step: 0,
            rate: f32::INFINITY,
            accum: 0.0,
            run: 0,
            skipping: false,
        }
    }

    /// Whether step `i` should reuse the previous prediction. Never true for the warm-up steps or the last step.
    pub fn should_skip(&mut self, i: usize) -> bool {
        let protected = i < WARMUP_STEPS || i + 1 >= self.steps || self.last_fresh.is_none();
        let skip = !protected
            && match self.mode {
                StepCacheMode::Off | StepCacheMode::Deep { .. } => false,
                StepCacheMode::Every(n) => !(i - WARMUP_STEPS).is_multiple_of(n as usize),
                StepCacheMode::Adaptive(th) => {
                    self.run < MAX_CONSECUTIVE_SKIPS
                        && self.rate.is_finite()
                        && self.accum + self.rate < th
                }
            };
        if skip {
            self.accum += if self.rate.is_finite() {
                self.rate
            } else {
                0.0
            };
            self.run += 1;
        } else {
            self.accum = 0.0;
            self.run = 0;
        }
        self.skipping = skip;
        skip
    }

    /// Records the prediction step `i` used. Computed steps update the change-rate estimate: the mean absolute
    /// difference to the previous computed prediction, relative to that prediction's mean magnitude, per step.
    pub fn observe(&mut self, i: usize, eps: &[f32]) {
        if self.skipping {
            return;
        }
        if let Some(prev) = &self.last_fresh {
            if prev.len() == eps.len() && i > self.last_fresh_step {
                let num: f64 = prev
                    .iter()
                    .zip(eps)
                    .map(|(a, b)| f64::from((a - b).abs()))
                    .sum();
                let den: f64 = prev.iter().map(|a| f64::from(a.abs())).sum();
                let r = if den > 0.0 {
                    (num / den) as f32
                } else {
                    f32::INFINITY
                };
                let r = r / (i - self.last_fresh_step) as f32;
                self.rate = if r.is_finite() { r } else { f32::INFINITY };
            }
        }
        self.last_fresh = Some(eps.to_vec());
        self.last_fresh_step = i;
    }
}

/// Runs `req` on `pipeline` with the step cache `mode` (`Off` runs every step, the same as `generate`).
///
/// # Errors
/// Any pipeline error (range checks, model errors), as its stable text code.
pub fn generate_cached(
    pipeline: &SdPipeline,
    req: &SdRequest<'_>,
    mode: StepCacheMode,
) -> Result<SdOutput, String> {
    if mode == StepCacheMode::Off {
        return pipeline.generate_with_hooks(req, None, None);
    }
    if let StepCacheMode::Deep { every, depth } = mode {
        let steps = req.steps as usize;
        let mut plan = |i: usize, _t: usize| deep_plan(i, steps, every, depth);
        return pipeline.generate_with_plan(req, Some(&mut plan), None);
    }
    let cache = RefCell::new(StepCache::new(mode, req.steps as usize));
    let mut skip = |i: usize, _t: usize| cache.borrow_mut().should_skip(i);
    let mut post =
        |i: usize, _t: usize, _x: &Tensor, eps: &Tensor| -> Result<Option<Tensor>, String> {
            let v = eps
                .flatten_all()
                .and_then(|e| e.to_vec1::<f32>())
                .map_err(|_| "step-cache-read".to_string())?;
            cache.borrow_mut().observe(i, &v);
            Ok(None)
        };
    pipeline.generate_with_hooks(req, Some(&mut skip), Some(&mut post))
}

/// DeepCache step plan: the warm-up steps, the last step and one step in `every` after the warm-up run the whole
/// U-Net; the others are shallow passes of `depth` blocks.
pub fn deep_plan(
    i: usize,
    steps: usize,
    every: u32,
    depth: u32,
) -> crate::image_diffusion_sd::StepPlan {
    use crate::image_diffusion_sd::StepPlan;
    if i < WARMUP_STEPS
        || i + 1 >= steps
        || (i - WARMUP_STEPS).is_multiple_of(every.max(1) as usize)
    {
        StepPlan::Full
    } else {
        StepPlan::Shallow(depth as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_the_grammar_and_refuses_the_rest() {
        assert_eq!(StepCacheMode::parse("off").unwrap(), StepCacheMode::Off);
        assert_eq!(StepCacheMode::parse("").unwrap(), StepCacheMode::Off);
        assert_eq!(
            StepCacheMode::parse("every=2").unwrap(),
            StepCacheMode::Every(2)
        );
        assert_eq!(
            StepCacheMode::parse(" Adaptive = 0.1 ").unwrap(),
            StepCacheMode::Adaptive(0.1)
        );
        assert_eq!(
            StepCacheMode::parse("deep=3").unwrap(),
            StepCacheMode::Deep { every: 3, depth: 1 }
        );
        assert_eq!(
            StepCacheMode::parse("deep=2:2").unwrap(),
            StepCacheMode::Deep { every: 2, depth: 2 }
        );
        {
            use crate::image_diffusion_sd::StepPlan;
            let plans: Vec<StepPlan> = (0..8).map(|i| deep_plan(i, 8, 3, 1)).collect();
            assert_eq!(plans[0..3], [StepPlan::Full; 3]);
            assert_eq!(plans[3], StepPlan::Shallow(1));
            assert_eq!(plans[5], StepPlan::Full);
            assert_eq!(plans[7], StepPlan::Full);
        }
        for bad in [
            "deep=1",
            "deep=6",
            "deep=3:0",
            "deep=3:3",
            "deep=x",
            "deep=3:",
            "every=1",
            "every=5",
            "every=x",
            "adaptive=0",
            "adaptive=2",
            "adaptive=nan",
            "skip=1",
            "on",
            &"x".repeat(40),
        ] {
            assert!(StepCacheMode::parse(bad).is_err(), "{bad}");
        }
    }

    fn run(mode: StepCacheMode, steps: usize, eps: impl Fn(usize) -> Vec<f32>) -> Vec<usize> {
        let mut c = StepCache::new(mode, steps);
        let mut skipped = Vec::new();
        let mut last = eps(0);
        for i in 0..steps {
            if c.should_skip(i) {
                skipped.push(i);
            } else {
                last = eps(i);
            }
            c.observe(i, &last);
        }
        skipped
    }

    #[test]
    fn every_protects_warmup_and_last_step() {
        assert_eq!(
            run(StepCacheMode::Every(2), 10, |i| vec![i as f32; 4]),
            vec![3, 5, 7]
        );
        assert_eq!(
            run(StepCacheMode::Every(3), 10, |i| vec![i as f32; 4]),
            vec![3, 4, 6, 7]
        );
        assert!(run(StepCacheMode::Off, 10, |i| vec![i as f32; 4]).is_empty());
        assert!(run(StepCacheMode::Every(2), 2, |i| vec![i as f32; 4]).is_empty());
    }

    #[test]
    fn adaptive_skips_only_slow_changes_and_caps_runs() {
        // Prediction barely changes: skips, but never more than MAX_CONSECUTIVE_SKIPS in a row.
        let slow = run(StepCacheMode::Adaptive(0.5), 20, |i| {
            vec![10.0 + 0.01 * i as f32; 8]
        });
        assert!(!slow.is_empty());
        assert!(!slow.contains(&0) && !slow.contains(&1) && !slow.contains(&19));
        let mut longest = 0;
        let mut cur = 0;
        for i in 0..20 {
            if slow.contains(&i) {
                cur += 1;
                longest = longest.max(cur);
            } else {
                cur = 0;
            }
        }
        assert!(longest <= MAX_CONSECUTIVE_SKIPS);
        // Prediction changes a lot every step: nothing is skipped.
        let fast = run(StepCacheMode::Adaptive(0.05), 20, |i| {
            vec![if i % 2 == 0 { 1.0 } else { -1.0 }; 8]
        });
        assert!(fast.is_empty(), "{fast:?}");
    }
}
