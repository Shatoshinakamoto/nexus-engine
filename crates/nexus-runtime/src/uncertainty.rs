// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-682 (cited in the comments below).
//
// File: crates/nexus-runtime/src/uncertainty.rs
// Purpose: Cross-slice epistemic uncertainty and divergence scoring, the shared fourth mode
//          "divergence" profile quality (profile columns 73..80 in every domain, 2026-12-08).
//          When several slices (or branches, or peers) answer the same question, the spread
//          between their answers is epistemic uncertainty (the model does not know), while the
//          noise inside each answer is aleatoric (the question is noisy). This module splits the
//          two exactly, carries them across multi-hop pipelines, and measures whether the stated
//          bounds are calibrated against observed outcomes.
//
// Math (all exact, no fitted constants):
//   - Scalar estimates (mean_i, var_i) from k slices, law of total variance:
//       aleatoric = mean_i(var_i), epistemic = population variance of mean_i,
//       total = aleatoric + epistemic.
//   - Categorical distributions p_i from k slices (BALD decomposition, nats):
//       total = H(mean_i p_i), aleatoric = mean_i H(p_i), epistemic = total - aleatoric
//       (the mutual information between prediction and slice, >= 0 by Jensen).
//   - Vector states (branches): per-dimension population variance across branches, averaged.
//   - Propagation through an affine hop y = g * x + e (e independent of x, with its own
//     aleatoric/epistemic parts): aleatoric_out = g^2 * aleatoric_in + e.aleatoric, and the same
//     for epistemic. Exact for independent terms; correlated hops are outside this model.
//   - Calibration: fraction of outcomes inside mean +/- z * sqrt(total) (empirical coverage).
//
// Inputs:  numbers from slices/branches (untrusted in the sense that they may be NaN or huge).
// Outputs: `Uncertainty`, `CategoricalUncertainty`, coverage fractions.
// Security controls:
//   - CWE-20: every input checked finite; probability vectors must be non-negative, same length,
//     and sum to 1 within 1e-3; refusals are typed errors, never panics.
//   - CWE-400: at most MAX_SLICES estimates and MAX_DIM dimensions per call.
//   - CWE-682: f64 accumulation; variances clamped at 0 against rounding.
// Dependencies: none beyond std and this crate's error type.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};

/// Most slices / branches / samples per call (CWE-400).
pub const MAX_SLICES: usize = 4096;
/// Most dimensions per vector or categories per distribution (CWE-400).
pub const MAX_DIM: usize = 1 << 20;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(m.to_string())
}

/// One slice's answer: its mean and its own (aleatoric) variance.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Estimate {
    pub mean: f64,
    pub var: f64,
}

/// Split uncertainty of a scalar answer (variances, same unit squared as the answer).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Uncertainty {
    pub mean: f64,
    pub aleatoric: f64,
    pub epistemic: f64,
}

impl Uncertainty {
    /// aleatoric + epistemic.
    pub fn total(&self) -> f64 {
        self.aleatoric + self.epistemic
    }
    /// Share of the total that is epistemic (0 when total is 0).
    pub fn epistemic_share(&self) -> f64 {
        let t = self.total();
        if t > 0.0 {
            self.epistemic / t
        } else {
            0.0
        }
    }
}

/// Split uncertainty of a categorical answer, in nats.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoricalUncertainty {
    pub mean_distribution: Vec<f64>,
    pub total: f64,
    pub aleatoric: f64,
    pub epistemic: f64,
}

/// Law-of-total-variance decomposition of k slice estimates.
///
/// Errors: empty input, more than MAX_SLICES, a non-finite mean or a negative/non-finite var.
pub fn decompose(slices: &[Estimate]) -> Result<Uncertainty> {
    if slices.is_empty() || slices.len() > MAX_SLICES {
        return Err(bad("need 1..=4096 slice estimates"));
    }
    for e in slices {
        // SECURITY: refuse NaN/inf and negative variances (CWE-20).
        if !e.mean.is_finite() || !e.var.is_finite() || e.var < 0.0 {
            return Err(bad("estimate must be finite with var >= 0"));
        }
    }
    let k = slices.len() as f64;
    let mean = slices.iter().map(|e| e.mean).sum::<f64>() / k;
    let aleatoric = slices.iter().map(|e| e.var).sum::<f64>() / k;
    let epistemic = (slices.iter().map(|e| (e.mean - mean).powi(2)).sum::<f64>() / k).max(0.0);
    Ok(Uncertainty {
        mean,
        aleatoric,
        epistemic,
    })
}

fn entropy(p: &[f64]) -> f64 {
    p.iter().filter(|x| **x > 0.0).map(|x| -x * x.ln()).sum()
}

/// BALD decomposition of k categorical distributions over the same categories.
pub fn decompose_categorical(dists: &[Vec<f32>]) -> Result<CategoricalUncertainty> {
    if dists.is_empty() || dists.len() > MAX_SLICES {
        return Err(bad("need 1..=4096 distributions"));
    }
    let n = dists[0].len();
    if n == 0 || n > MAX_DIM {
        return Err(bad("distribution length out of range"));
    }
    let mut mean = vec![0f64; n];
    let mut aleatoric = 0f64;
    for d in dists {
        if d.len() != n {
            return Err(bad("distributions differ in length"));
        }
        let mut s = 0f64;
        for x in d {
            if !x.is_finite() || *x < 0.0 {
                return Err(bad("probabilities must be finite and >= 0"));
            }
            s += *x as f64;
        }
        if (s - 1.0).abs() > 1e-3 {
            return Err(bad("a distribution does not sum to 1"));
        }
        let p: Vec<f64> = d.iter().map(|x| *x as f64 / s).collect();
        aleatoric += entropy(&p);
        for (m, x) in mean.iter_mut().zip(&p) {
            *m += x;
        }
    }
    let k = dists.len() as f64;
    for m in &mut mean {
        *m /= k;
    }
    aleatoric /= k;
    let total = entropy(&mean);
    // Jensen: total >= aleatoric; clamp rounding.
    let epistemic = (total - aleatoric).max(0.0);
    Ok(CategoricalUncertainty {
        mean_distribution: mean,
        total,
        aleatoric,
        epistemic,
    })
}

/// Divergence between branch/peer state vectors: mean over dimensions of the population
/// variance across branches (epistemic), with per-branch noise variances as aleatoric (0 if None).
pub fn vector_divergence(states: &[Vec<f32>], noise_var: Option<&[f64]>) -> Result<Uncertainty> {
    if states.is_empty() || states.len() > MAX_SLICES {
        return Err(bad("need 1..=4096 states"));
    }
    let d = states[0].len();
    if d == 0 || d > MAX_DIM || states.iter().any(|s| s.len() != d) {
        return Err(bad("states must share one non-empty dimension"));
    }
    if states.iter().flatten().any(|x| !x.is_finite()) {
        return Err(bad("state values must be finite"));
    }
    if let Some(nv) = noise_var {
        if nv.len() != states.len() || nv.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(bad("noise_var must give one finite var >= 0 per state"));
        }
    }
    let k = states.len() as f64;
    let mut epi = 0f64;
    let mut grand = 0f64;
    for j in 0..d {
        let m = states.iter().map(|s| s[j] as f64).sum::<f64>() / k;
        grand += m;
        epi += states
            .iter()
            .map(|s| (s[j] as f64 - m).powi(2))
            .sum::<f64>()
            / k;
    }
    let ale = noise_var
        .map(|nv| nv.iter().sum::<f64>() / k)
        .unwrap_or(0.0);
    Ok(Uncertainty {
        mean: grand / d as f64,
        aleatoric: ale,
        epistemic: (epi / d as f64).max(0.0),
    })
}

/// Carries `input` through an affine hop y = gain * x + hop_noise (independent terms).
pub fn propagate_affine(input: Uncertainty, gain: f64, hop: Uncertainty) -> Result<Uncertainty> {
    if !gain.is_finite() {
        return Err(bad("gain must be finite"));
    }
    let g2 = gain * gain;
    Ok(Uncertainty {
        mean: gain * input.mean + hop.mean,
        aleatoric: g2 * input.aleatoric + hop.aleatoric,
        epistemic: g2 * input.epistemic + hop.epistemic,
    })
}

/// Carries uncertainty through a pipeline of (gain, hop) stages in order.
pub fn propagate_pipeline(
    input: Uncertainty,
    stages: &[(f64, Uncertainty)],
) -> Result<Uncertainty> {
    if stages.len() > MAX_SLICES {
        return Err(bad("too many stages"));
    }
    stages
        .iter()
        .try_fold(input, |u, (g, h)| propagate_affine(u, *g, *h))
}

/// Empirical coverage: fraction of `outcomes` inside mean +/- z * sqrt(total) of the paired bound.
pub fn coverage(bounds: &[Uncertainty], outcomes: &[f64], z: f64) -> Result<f64> {
    if bounds.is_empty() || bounds.len() != outcomes.len() || bounds.len() > MAX_SLICES * 256 {
        return Err(bad("bounds and outcomes must pair up"));
    }
    if !z.is_finite() || z <= 0.0 || outcomes.iter().any(|x| !x.is_finite()) {
        return Err(bad("z and outcomes must be finite, z > 0"));
    }
    let inside = bounds
        .iter()
        .zip(outcomes)
        .filter(|(b, y)| (**y - b.mean).abs() <= z * b.total().sqrt())
        .count();
    Ok(inside as f64 / bounds.len() as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agreeing_slices_have_zero_epistemic() {
        let u = decompose(
            &[Estimate {
                mean: 2.0,
                var: 0.5,
            }; 3],
        )
        .unwrap();
        assert_eq!((u.mean, u.aleatoric, u.epistemic), (2.0, 0.5, 0.0));
        let c = decompose_categorical(&[vec![0.25, 0.75], vec![0.25, 0.75]]).unwrap();
        assert!(c.epistemic.abs() < 1e-12);
    }

    #[test]
    fn refuses_bad_input() {
        assert!(decompose(&[]).is_err());
        assert!(decompose(&[Estimate {
            mean: f64::NAN,
            var: 0.0
        }])
        .is_err());
        assert!(decompose_categorical(&[vec![0.5, 0.6]]).is_err());
        assert!(vector_divergence(&[vec![1.0], vec![1.0, 2.0]], None).is_err());
    }
}
