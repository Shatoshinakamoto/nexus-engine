//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/ogec_sampler.rs
// Purpose: OGEC-2 of docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md: a
//          per-patch convergence profiler for few-step diffusion samplers.
//          It measures spec section 3.1's "lateral inhibition patch pruning"
//          claim (patches whose velocity stops changing can be frozen) on a
//          real model before any kernel work is done.
//
//          At each step after the first, the profiler compares the model's
//          prediction for every latent patch with the previous step's
//          prediction: `c(p) = ||eps_i(p) - eps_{i-1}(p)|| / ||eps_{i-1}(p)||`.
//          With a threshold `tau` set, a patch with `c(p) < tau` is frozen for
//          the rest of the run: its prediction is replaced by its last
//          computed one, which is exactly what a token-skipping model (a
//          diffusion transformer that drops the patch) would use. The share
//          of frozen patch-steps is the compute such a model could skip; the
//          picture change against an unfrozen run with the same seed is the
//          quality cost.
//
//          For a convolutional U-Net (SD-Turbo) freezing saves no compute:
//          the U-Net still runs over every position. The profile answers
//          whether the idea is worth building for transformer back ends.
// Inputs:  `(x, eps)` tensors from `SdTurbo::generate_with_step_hook`, shape
//          `(1, 4, h, w)`, produced in process.
// Outputs: per-step statistics (`StepStats`) and an optional replacement
//          prediction.
// Security controls: CWE-20 / CWE-400 - patch size range-checked, tensor shapes
//          checked against the first step, thresholds validated; no `unsafe`;
//          no prompts or pixels are logged (CWE-532).
// Dependencies: candle-core (already pinned).
// =============================================================================

use candle_core::{Device, Tensor};

/// Thresholds reported in every `StepStats::frac_below` (relative change).
pub const REPORT_TAUS: [f32; 6] = [0.02, 0.05, 0.1, 0.2, 0.3, 0.5];

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string().chars().take(120).collect()
}

/// Statistics of one sampler step (from the second step on).
#[derive(Clone, Debug, serde::Serialize)]
pub struct StepStats {
    /// Step index (0-based).
    pub step: usize,
    /// Quantiles (10 %, 50 %, 90 %) of the relative per-patch change.
    pub change_p10: f32,
    pub change_p50: f32,
    pub change_p90: f32,
    /// `(tau, fraction of patches with change < tau)` for `REPORT_TAUS`.
    pub frac_below: Vec<(f32, f32)>,
    /// Fraction of patches frozen at this step (after applying `tau`).
    pub frozen: f32,
}

/// Per-patch L2 norms of a channel-major `(4, h, w)` buffer over square
/// patches of `patch` latent cells (edge patches may be smaller).
pub fn patch_norms(v: &[f32], h: usize, w: usize, patch: usize) -> Vec<f32> {
    let (ph, pw) = (h.div_ceil(patch), w.div_ceil(patch));
    let mut out = vec![0f32; ph * pw];
    let plane = h * w;
    for c in 0..v.len() / plane {
        for y in 0..h {
            for x in 0..w {
                let a = v[c * plane + y * w + x];
                out[(y / patch) * pw + x / patch] += a * a;
            }
        }
    }
    out.iter_mut().for_each(|s| *s = s.sqrt());
    out
}

fn quantile(sorted: &[f32], q: f32) -> f32 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f32 * q).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

/// The profiler. Use one per generation; pass `on_step` as the hook.
pub struct PatchProfiler {
    patch: usize,
    tau: f32,
    shape: Option<(usize, usize)>,
    prev_eps: Option<Vec<f32>>,
    frozen: Vec<bool>,
    /// Steps recorded so far (from the second step on).
    pub steps: Vec<StepStats>,
    /// Patch-steps frozen / patch-steps total, over all steps.
    frozen_patch_steps: usize,
    total_patch_steps: usize,
}

impl PatchProfiler {
    /// `patch` in 1..=16 latent cells (2 = a DiT-style 16 px patch);
    /// `tau` in 0.0..=10.0 (0 = profile only, nothing frozen).
    pub fn new(patch: usize, tau: f32) -> Result<Self, String> {
        // SECURITY: CWE-20 - bounded patch size and a finite, bounded threshold.
        if !(1..=16).contains(&patch) || !tau.is_finite() || !(0.0..=10.0).contains(&tau) {
            return Err("profiler-config-invalid".into());
        }
        Ok(Self {
            patch,
            tau,
            shape: None,
            prev_eps: None,
            frozen: Vec::new(),
            steps: Vec::new(),
            frozen_patch_steps: 0,
            total_patch_steps: 0,
        })
    }

    /// Share of patch-steps whose prediction was reused (would be skipped
    /// by a token-skipping model), over all steps including the first.
    pub fn frozen_share(&self) -> f32 {
        if self.total_patch_steps == 0 {
            0.0
        } else {
            self.frozen_patch_steps as f32 / self.total_patch_steps as f32
        }
    }

    /// The step hook: records statistics and, when `tau > 0`, returns the
    /// prediction with frozen patches replaced by their last computed one.
    pub fn on_step(
        &mut self,
        step: usize,
        _x: &Tensor,
        eps: &Tensor,
    ) -> Result<Option<Tensor>, String> {
        let (n, c, h, w) = eps.dims4().map_err(e2s)?;
        if n != 1 || c != 4 {
            return Err("profiler-shape".into());
        }
        match self.shape {
            None => self.shape = Some((h, w)),
            Some(s) if s != (h, w) => return Err("profiler-shape".into()),
            _ => {}
        }
        let cur = eps
            .flatten_all()
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(e2s)?;
        let (ph, pw) = (h.div_ceil(self.patch), w.div_ceil(self.patch));
        let npatch = ph * pw;
        if self.frozen.is_empty() {
            self.frozen = vec![false; npatch];
        }
        self.total_patch_steps += npatch;
        let Some(prev) = self.prev_eps.take() else {
            self.prev_eps = Some(cur);
            return Ok(None);
        };
        // Relative change per patch against the previous prediction.
        let diff: Vec<f32> = cur.iter().zip(&prev).map(|(a, b)| a - b).collect();
        let dn = patch_norms(&diff, h, w, self.patch);
        let pn = patch_norms(&prev, h, w, self.patch);
        let change: Vec<f32> = dn.iter().zip(&pn).map(|(d, p)| d / (p + 1e-6)).collect();
        let mut sorted = change.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let frac_below = REPORT_TAUS
            .iter()
            .map(|&t| {
                (
                    t,
                    change.iter().filter(|&&c| c < t).count() as f32 / npatch as f32,
                )
            })
            .collect();
        // Freeze: a patch whose prediction stopped changing keeps its last
        // computed prediction from now on (already-frozen patches stay so).
        if self.tau > 0.0 {
            for (f, &c) in self.frozen.iter_mut().zip(&change) {
                if c < self.tau {
                    *f = true;
                }
            }
        }
        let nfrozen = self.frozen.iter().filter(|&&f| f).count();
        self.frozen_patch_steps += nfrozen;
        self.steps.push(StepStats {
            step,
            change_p10: quantile(&sorted, 0.1),
            change_p50: quantile(&sorted, 0.5),
            change_p90: quantile(&sorted, 0.9),
            frac_below,
            frozen: nfrozen as f32 / npatch as f32,
        });
        if nfrozen == 0 {
            self.prev_eps = Some(cur);
            return Ok(None);
        }
        // Build the prediction actually used: previous values on frozen
        // patches. That vector is also the "last computed" for the next step.
        let plane = h * w;
        let mut used = cur;
        for ch in 0..4 {
            for y in 0..h {
                for x in 0..w {
                    if self.frozen[(y / self.patch) * pw + x / self.patch] {
                        let i = ch * plane + y * w + x;
                        used[i] = prev[i];
                    }
                }
            }
        }
        let t = Tensor::from_vec(used.clone(), (1, 4, h, w), &Device::Cpu).map_err(e2s)?;
        self.prev_eps = Some(used);
        Ok(Some(t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(v: Vec<f32>, h: usize, w: usize) -> Tensor {
        Tensor::from_vec(v, (1, 4, h, w), &Device::Cpu).unwrap()
    }

    #[test]
    fn patch_norms_sum_squares_per_patch() {
        // 4 channels of a 2x4 plane, patch 2 -> two patches.
        let v: Vec<f32> = (0..32)
            .map(|i| {
                if i % 8 < 2 || (i % 8 >= 4 && i % 8 < 6) {
                    1.0
                } else {
                    0.0
                }
            })
            .collect();
        let n = patch_norms(&v, 2, 4, 2);
        assert_eq!(n.len(), 2);
        assert!((n[0] - 4.0f32.sqrt() * 2.0).abs() < 1e-6, "{n:?}");
        assert_eq!(n[1], 0.0);
    }

    #[test]
    fn config_is_validated() {
        assert!(PatchProfiler::new(0, 0.1).is_err());
        assert!(PatchProfiler::new(17, 0.1).is_err());
        assert!(PatchProfiler::new(2, f32::NAN).is_err());
        assert!(PatchProfiler::new(2, -1.0).is_err());
        assert!(PatchProfiler::new(2, 0.1).is_ok());
    }

    #[test]
    fn profile_only_never_replaces() {
        let mut p = PatchProfiler::new(2, 0.0).unwrap();
        let x = t(vec![0.0; 64], 4, 4);
        assert!(p.on_step(0, &x, &t(vec![1.0; 64], 4, 4)).unwrap().is_none());
        assert!(p.on_step(1, &x, &t(vec![1.0; 64], 4, 4)).unwrap().is_none());
        assert_eq!(p.steps.len(), 1);
        assert_eq!(p.steps[0].change_p50, 0.0);
        assert_eq!(p.steps[0].frac_below[0].1, 1.0);
    }

    #[test]
    fn frozen_patches_reuse_their_last_prediction() {
        let mut p = PatchProfiler::new(2, 0.1).unwrap();
        let x = t(vec![0.0; 64], 4, 4);
        p.on_step(0, &x, &t(vec![1.0; 64], 4, 4)).unwrap();
        // Step 1: only the top-left 2x2 patch (in every channel) changes a lot.
        let mut e1 = vec![1.0f32; 64];
        for ch in 0..4 {
            for (y, x) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                e1[ch * 16 + y * 4 + x] = 5.0;
            }
        }
        let used = p.on_step(1, &x, &t(e1.clone(), 4, 4)).unwrap().unwrap();
        let u = used.flatten_all().unwrap().to_vec1::<f32>().unwrap();
        // The changing patch keeps its new value; the three still ones are frozen.
        assert_eq!(u[0], 5.0);
        assert_eq!(u[3], 1.0);
        assert!((p.steps[0].frozen - 0.75).abs() < 1e-6);
        // Step 2: a frozen patch stays frozen even if the model now changes it.
        let used = p.on_step(2, &x, &t(vec![9.0; 64], 4, 4)).unwrap().unwrap();
        let u = used.flatten_all().unwrap().to_vec1::<f32>().unwrap();
        assert_eq!(u[3], 1.0);
        assert_eq!(u[0], 9.0);
        // 3 patches frozen on each of 2 later steps, out of 4 patches x 3 steps.
        assert!((p.frozen_share() - 6.0 / 12.0).abs() < 1e-6);
    }

    #[test]
    fn shape_change_is_refused() {
        let mut p = PatchProfiler::new(2, 0.1).unwrap();
        p.on_step(0, &t(vec![0.0; 64], 4, 4), &t(vec![1.0; 64], 4, 4))
            .unwrap();
        assert_eq!(
            p.on_step(1, &t(vec![0.0; 128], 4, 8), &t(vec![1.0; 128], 4, 8))
                .unwrap_err(),
            "profiler-shape"
        );
    }
}
