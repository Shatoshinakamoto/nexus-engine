//! =============================================================================
//! File: crates/nexus-runtime/src/dp.rs
//! Purpose: differential privacy for training that may be shared (roadmap
//!          NT-06): DP-SGD building blocks (per-example clipping, Gaussian
//!          noise from the OS CSPRNG, Poisson sampling) and a Renyi-DP
//!          accountant for the Poisson-sampled Gaussian mechanism that turns
//!          (sampling rate, noise multiplier, steps, delta) into epsilon.
//! Inputs:  hyper-parameters from the caller (range-checked here).
//! Outputs: noise, sampling decisions, (epsilon, best order).
//! Trust boundaries: none crossed; parameters come from local policy files and
//!          are validated (CWE-20). The epsilon written into a `.nxu` is a
//!          signed claim by its trainer: peers cannot verify it (documented).
//! Security controls:
//!   - Noise and sampling use `ring::rand::SystemRandom` (OS CSPRNG): seeded
//!     or predictable noise would let an observer subtract it (NIST SP 800-90A
//!     via the OS; CLAUDE.md "no rand() for secrets").
//!   - The accountant follows the published RDP analysis (Mironov 2017;
//!     Mironov, Talwar, Zhang 2019) and the RDP-to-(eps, delta) conversion of
//!     Balle et al. 2020, exactly as Google's `dp-accounting` 0.4.4 computes it
//!     for integer orders 2..=256; tests compare against values produced by
//!     that library.
//!   - Every input is range-checked; a mistake yields an error, never a
//!     smaller epsilon (fail closed).
//!
//! Dependencies: `ring` 0.17.14 (already pinned; CSPRNG). No new crate.
//!
//! =============================================================================

use ring::rand::{SecureRandom, SystemRandom};

/// RDP orders used by the accountant (integers 2..=256, as `dp-accounting`'s
/// common choice; the best one is reported).
pub const ORDERS: std::ops::RangeInclusive<u32> = 2..=256;

/// DP-SGD settings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DpParams {
    /// Gaussian noise standard deviation divided by the clip norm (sigma).
    pub noise_multiplier: f64,
    /// Per-example L2 clip norm C.
    pub clip_norm: f64,
    /// Target delta (usually below 1 / number of examples).
    pub delta: f64,
}

impl DpParams {
    /// Range checks (CWE-20). `NaN` fails.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(self.noise_multiplier >= 0.3 && self.noise_multiplier <= 20.0) {
            return Err("the DP noise multiplier must be within 0.3..=20");
        }
        if !(self.clip_norm > 0.0 && self.clip_norm <= 100.0) {
            return Err("the DP clip norm must be above 0 and at most 100");
        }
        if !(self.delta > 0.0 && self.delta <= 1e-3) {
            return Err("the DP delta must be above 0 and at most 0.001");
        }
        Ok(())
    }
}

fn log_add(a: f64, b: f64) -> f64 {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    if lo == f64::NEG_INFINITY {
        return hi;
    }
    (lo - hi).exp().ln_1p() + hi
}

/// `ln C(n, k)` for integers, as a sum of logs (no gamma function needed).
fn log_comb(n: u32, k: u32) -> f64 {
    let k = k.min(n - k);
    (1..=k).map(|i| ((n - k + i) as f64 / i as f64).ln()).sum()
}

/// RDP of one step of the Poisson-sampled Gaussian mechanism at integer
/// order `alpha` (Mironov, Talwar, Zhang 2019, section 3.3).
pub fn rdp_step(q: f64, sigma: f64, alpha: u32) -> f64 {
    if q == 0.0 {
        return 0.0;
    }
    if q >= 1.0 {
        return alpha as f64 / (2.0 * sigma * sigma);
    }
    let (lq, l1q) = (q.ln(), (-q).ln_1p());
    let mut log_a = f64::NEG_INFINITY;
    for i in 0..=alpha {
        let coef = log_comb(alpha, i) + i as f64 * lq + (alpha - i) as f64 * l1q;
        let s = coef + ((i as f64) * (i as f64) - i as f64) / (2.0 * sigma * sigma);
        log_a = log_add(log_a, s);
    }
    log_a / (alpha as f64 - 1.0)
}

/// Epsilon for `steps` steps at sampling rate `q` and noise multiplier
/// `sigma`, for the given `delta`. Returns `(epsilon, best_order)`.
///
/// # Errors
/// Out-of-range inputs (fail closed: no number is better than a wrong one).
pub fn epsilon(q: f64, sigma: f64, steps: u64, delta: f64) -> Result<(f64, u32), &'static str> {
    if !(q > 0.0 && q <= 1.0) {
        return Err("the sampling rate must be above 0 and at most 1");
    }
    if !(sigma > 0.0 && sigma.is_finite()) {
        return Err("the noise multiplier must be above 0");
    }
    if !(delta > 0.0 && delta < 1.0) {
        return Err("delta must be within (0, 1)");
    }
    let mut best = (f64::INFINITY, 0u32);
    for a in ORDERS {
        let r = rdp_step(q, sigma, a) * steps as f64;
        let af = a as f64;
        // A negative RDP or a tiny one where delta alone covers the loss
        // means epsilon 0 (dp-accounting's two early-exit cases).
        let eps = if r < 0.0 || delta * delta + (-r).exp_m1() > 0.0 {
            0.0
        } else {
            // Balle et al. 2020, Theorem 21 (dp-accounting `compute_epsilon`).
            r + (-1.0 / af).ln_1p() - (delta * af).ln() / (af - 1.0)
        };
        if eps < best.0 {
            best = (eps, a);
        }
    }
    if !best.0.is_finite() {
        return Err("epsilon is unbounded for these settings");
    }
    Ok((best.0.max(0.0), best.1))
}

/// One DP training run, for composition: sampling rate, noise multiplier, steps.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpRun {
    pub q: f64,
    pub sigma: f64,
    pub steps: u64,
}

/// Epsilon of several runs on the same data together (RDP adds up per order,
/// then one conversion), so repeated passive runs spend one shared budget.
///
/// # Errors
/// Any run out of range, or no run at all (fail closed).
pub fn epsilon_composed(runs: &[DpRun], delta: f64) -> Result<(f64, u32), &'static str> {
    if runs.is_empty() {
        return Err("no DP run to account for");
    }
    for r in runs {
        if !(r.q > 0.0 && r.q <= 1.0 && r.sigma > 0.0 && r.sigma.is_finite()) {
            return Err("a recorded DP run is out of range");
        }
    }
    if !(delta > 0.0 && delta < 1.0) {
        return Err("delta must be within (0, 1)");
    }
    let mut best = (f64::INFINITY, 0u32);
    for a in ORDERS {
        let r: f64 = runs
            .iter()
            .map(|x| rdp_step(x.q, x.sigma, a) * x.steps as f64)
            .sum();
        let af = a as f64;
        let eps = if r < 0.0 || delta * delta + (-r).exp_m1() > 0.0 {
            0.0
        } else {
            r + (-1.0 / af).ln_1p() - (delta * af).ln() / (af - 1.0)
        };
        if eps < best.0 {
            best = (eps, a);
        }
    }
    if !best.0.is_finite() {
        return Err("epsilon is unbounded for these settings");
    }
    Ok((best.0.max(0.0), best.1))
}

/// Source of DP randomness: the OS CSPRNG.
pub struct DpRng(SystemRandom);

impl Default for DpRng {
    fn default() -> Self {
        Self(SystemRandom::new())
    }
}

impl DpRng {
    /// A uniform number in `(0, 1)` with 53 random bits.
    ///
    /// # Errors
    /// The OS random source failed (training must stop: fail closed).
    pub fn uniform(&self) -> Result<f64, String> {
        let mut b = [0u8; 8];
        self.0
            .fill(&mut b)
            .map_err(|_| "the system random source failed".to_string())?;
        let v = u64::from_le_bytes(b) >> 11;
        // (v + 0.5) / 2^53 is never exactly 0 or 1.
        Ok((v as f64 + 0.5) / (1u64 << 53) as f64)
    }

    /// Fills `out` with independent N(0, std^2) samples (Box-Muller).
    pub fn gaussian(&self, out: &mut [f64], std: f64) -> Result<(), String> {
        let mut i = 0;
        while i < out.len() {
            let (u1, u2) = (self.uniform()?, self.uniform()?);
            let rad = (-2.0 * u1.ln()).sqrt() * std;
            let th = std::f64::consts::TAU * u2;
            out[i] = rad * th.cos();
            if i + 1 < out.len() {
                out[i + 1] = rad * th.sin();
            }
            i += 2;
        }
        Ok(())
    }

    /// Poisson sampling: true with probability `q`.
    pub fn bernoulli(&self, q: f64) -> Result<bool, String> {
        Ok(self.uniform()? < q)
    }
}

/// Scale factor that clips a vector of L2 norm `norm` to at most `clip`.
pub fn clip_factor(norm: f64, clip: f64) -> f64 {
    if norm > clip && norm.is_finite() {
        clip / norm
    } else if norm.is_finite() {
        1.0
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference values from Google `dp-accounting` 0.4.4
    /// (`RdpAccountant(orders=range(2, 257))`, `PoissonSampledDpEvent(q,
    /// GaussianDpEvent(sigma))` composed `steps` times, `get_epsilon(delta)`),
    /// computed 2026-12-01; the script is archived with the test run.
    const REFERENCE: [(f64, f64, u64, f64, f64); 5] = [
        (0.01, 1.1, 1000, 1e-5, 1.7252908180449444),
        (256.0 / 60000.0, 1.1, 14062, 1e-5, 2.5969811785948815),
        (0.05, 1.0, 200, 1e-6, 6.138643767693601),
        (1.0, 4.0, 10, 1e-5, 3.6278518728252274),
        (0.2, 2.0, 50, 1e-5, 3.8695369149521506),
    ];

    #[test]
    fn the_accountant_matches_the_dp_accounting_reference() {
        for (q, s, t, d, want) in REFERENCE {
            let (got, order) = epsilon(q, s, t, d).unwrap();
            assert!(
                (got - want).abs() < 1e-9 * want.max(1.0),
                "q={q} sigma={s} T={t}: {got} vs {want} (order {order})"
            );
        }
    }

    #[test]
    fn epsilon_moves_the_right_way_and_bad_inputs_fail_closed() {
        let base = epsilon(0.01, 1.0, 1000, 1e-5).unwrap().0;
        assert!(
            epsilon(0.01, 2.0, 1000, 1e-5).unwrap().0 < base,
            "more noise, less epsilon"
        );
        assert!(
            epsilon(0.01, 1.0, 2000, 1e-5).unwrap().0 > base,
            "more steps, more epsilon"
        );
        assert!(
            epsilon(0.02, 1.0, 1000, 1e-5).unwrap().0 > base,
            "larger batches, more epsilon"
        );
        assert!(epsilon(0.0, 1.0, 10, 1e-5).is_err());
        assert!(epsilon(0.1, f64::NAN, 10, 1e-5).is_err());
        assert!(epsilon(0.1, 1.0, 10, 0.0).is_err());
        assert!(DpParams {
            noise_multiplier: 0.1,
            clip_norm: 1.0,
            delta: 1e-5
        }
        .validate()
        .is_err());
        assert!(DpParams {
            noise_multiplier: 1.0,
            clip_norm: f64::NAN,
            delta: 1e-5
        }
        .validate()
        .is_err());
        assert!(DpParams {
            noise_multiplier: 1.0,
            clip_norm: 1.0,
            delta: 0.5
        }
        .validate()
        .is_err());
        assert!(DpParams {
            noise_multiplier: 1.0,
            clip_norm: 1.0,
            delta: 1e-5
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn composition_of_identical_runs_equals_one_long_run() {
        let one = DpRun {
            q: 0.01,
            sigma: 1.1,
            steps: 500,
        };
        let (two, _) = epsilon_composed(&[one, one], 1e-5).unwrap();
        assert!((two - 1.7252908180449444).abs() < 1e-9, "{two}");
        assert!(epsilon_composed(&[], 1e-5).is_err());
        let three = epsilon_composed(
            &[
                one,
                one,
                DpRun {
                    q: 0.05,
                    sigma: 1.0,
                    steps: 10,
                },
            ],
            1e-5,
        )
        .unwrap()
        .0;
        assert!(three > two);
    }

    #[test]
    fn noise_is_gaussian_unpredictable_and_clipping_bounds_norms() {
        let rng = DpRng::default();
        let mut a = vec![0f64; 200_000];
        rng.gaussian(&mut a, 2.0).unwrap();
        let n = a.len() as f64;
        let mean = a.iter().sum::<f64>() / n;
        let var = a.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
        assert!(mean.abs() < 0.03, "mean {mean}");
        assert!((var.sqrt() - 2.0).abs() < 0.03, "std {}", var.sqrt());
        let mut b = vec![0f64; 8];
        let mut c = vec![0f64; 8];
        rng.gaussian(&mut b, 1.0).unwrap();
        rng.gaussian(&mut c, 1.0).unwrap();
        assert_ne!(b, c, "two draws differ (not seeded)");
        let hits = (0..20_000).filter(|_| rng.bernoulli(0.1).unwrap()).count();
        assert!((1700..2300).contains(&hits), "{hits}");
        assert_eq!(clip_factor(0.5, 1.0), 1.0);
        assert!((clip_factor(4.0, 1.0) - 0.25).abs() < 1e-12);
        assert_eq!(clip_factor(f64::NAN, 1.0), 0.0);
    }
}
