// =============================================================================
// File: crates/nexus-mesh/src/dp.rs
// Purpose: Differential privacy for cross-organisation shared pools (encyclopedia CAP-213):
//          per-trajectory gradient clipping, calibrated Gaussian noise drawn from the OS CSPRNG,
//          a Renyi-DP (RDP) accountant for the Gaussian mechanism, and a per-namespace privacy
//          ledger in the mesh store that refuses any export once the composed epsilon would pass
//          `[privacy] max_epsilon`.
// Inputs:  per-trajectory gradients (f32 vectors), noise multiplier sigma, clip norm C, delta.
// Outputs: a privatised mean gradient; a [`DpReceipt`] (epsilon, delta, sigma, C); ledger rows.
// Trust boundary: the gradients are local; the receipt travels with exported deltas and skills.
// Security controls:
//   - Privacy (NIST SP 800-226 guidance on DP deployment; ASVS V8 data protection): sensitivity
//     bounded by clipping every trajectory to L2 norm <= C before summing; Gaussian noise with
//     std sigma*C; epsilon from RDP composition (Mironov 2017, Prop. 3 conversion).
//   - Randomness: noise uses ring::rand::SystemRandom (OS CSPRNG), never a seeded PRNG (CWE-338).
//   - Budget enforcement fails closed: an export that would exceed the cap is refused and the
//     ledger is unchanged (transaction).
// Limits (documented in docs/features/knowledge-mesh.md): sampling rate q = 1 (full batch per
//   step; no subsampling amplification is claimed); floating-point noise is not hardened
//   against the Mironov 2012 low-order-bit attack.
// Dependencies: ring (CSPRNG), rusqlite (ledger).
// =============================================================================

use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, OptionalExtension};

use crate::skill::DpReceipt;
use crate::store::Store;
use crate::{MeshError, Result};

/// RDP orders the accountant evaluates (dense near 1, sparse far out).
pub fn orders() -> Vec<f64> {
    let mut v: Vec<f64> = (0..400).map(|i| 1.01 + i as f64 * 0.01).collect(); // 1.01 .. 5.0
    v.extend((0..60).map(|i| 5.0 + i as f64 * 0.25)); // .. 20
    v.extend((0..44).map(|i| 20.0 + i as f64 * 1.0)); // .. 64
    v.extend([96.0, 128.0, 256.0, 512.0]);
    v
}

/// Gaussian-mechanism RDP accountant (sampling rate 1).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Accountant {
    /// Composed steps per noise multiplier: (sigma, steps).
    pub steps: Vec<(f64, u64)>,
}

impl Accountant {
    /// Records `n` steps at noise multiplier `sigma`.
    pub fn step(&mut self, sigma: f64, n: u64) {
        match self.steps.iter_mut().find(|(s, _)| *s == sigma) {
            Some(e) => e.1 += n,
            None => self.steps.push((sigma, n)),
        }
    }

    /// Composed RDP at order `alpha`: sum over steps of alpha / (2 sigma^2).
    pub fn rdp(&self, alpha: f64) -> f64 {
        self.steps
            .iter()
            .map(|(s, n)| *n as f64 * alpha / (2.0 * s * s))
            .sum()
    }

    /// (epsilon, delta)-DP: min over orders of RDP(alpha) + ln(1/delta) / (alpha - 1).
    ///
    /// Errors: `bad_delta` unless 0 < delta < 1.
    pub fn epsilon(&self, delta: f64) -> Result<f64> {
        if !(delta > 0.0 && delta < 1.0) {
            return Err(MeshError("bad_delta"));
        }
        let l = (1.0 / delta).ln();
        Ok(orders()
            .into_iter()
            .map(|a| self.rdp(a) + l / (a - 1.0))
            .fold(f64::INFINITY, f64::min))
    }
}

/// Uniform f64 in (0, 1] from the OS CSPRNG (53 random bits).
fn uniform(rng: &SystemRandom) -> Result<f64> {
    let mut b = [0u8; 8];
    rng.fill(&mut b).map_err(|_| MeshError("rng"))?;
    let x = u64::from_le_bytes(b) >> 11;
    Ok((x as f64 + 1.0) / (1u64 << 53) as f64)
}

/// One standard normal sample (Box-Muller on CSPRNG uniforms).
pub fn gaussian(rng: &SystemRandom) -> Result<f64> {
    let (u1, u2) = (uniform(rng)?, uniform(rng)?);
    Ok((-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos())
}

/// DP-SGD aggregation of one step: clips every trajectory gradient to L2 norm `clip`, sums,
/// adds N(0, (sigma*clip)^2) per coordinate and divides by the batch size.
///
/// Errors: `empty_batch`, `ragged_batch`, `bad_dp_params`, `rng`.
pub fn privatize(per_traj: &[Vec<f32>], clip: f64, sigma: f64) -> Result<Vec<f32>> {
    let first = per_traj.first().ok_or(MeshError("empty_batch"))?;
    if !(clip > 0.0 && clip.is_finite() && sigma > 0.0 && sigma.is_finite()) {
        return Err(MeshError("bad_dp_params"));
    }
    let d = first.len();
    let mut sum = vec![0f64; d];
    for g in per_traj {
        if g.len() != d {
            return Err(MeshError("ragged_batch"));
        }
        let norm = g
            .iter()
            .map(|x| (*x as f64) * (*x as f64))
            .sum::<f64>()
            .sqrt();
        // SECURITY: clipping bounds each trajectory's influence (the DP sensitivity).
        let f = if norm > clip { clip / norm } else { 1.0 };
        for (s, x) in sum.iter_mut().zip(g) {
            *s += *x as f64 * f;
        }
    }
    let rng = SystemRandom::new();
    let b = per_traj.len() as f64;
    sum.iter()
        .map(|s| Ok(((s + gaussian(&rng)? * sigma * clip) / b) as f32))
        .collect()
}

/// Builds a receipt for a finished DP run.
pub fn receipt(acc: &Accountant, delta: f64, sigma: f64, clip: f64) -> Result<DpReceipt> {
    Ok(DpReceipt {
        epsilon: acc.epsilon(delta)?,
        delta,
        noise_multiplier: sigma,
        clip_norm: clip,
    })
}

const LEDGER: &str =
    "CREATE TABLE IF NOT EXISTS dp_ledger(namespace TEXT PRIMARY KEY, epsilon REAL NOT NULL,
  delta REAL NOT NULL, exports INTEGER NOT NULL)";

impl Store {
    /// Total (epsilon, delta, exports) spent on cross-tenant exports from `ns`.
    pub fn dp_spent(&self, ns: &str) -> Result<(f64, f64, i64)> {
        self.conn()
            .execute_batch(LEDGER)
            .map_err(|_| MeshError("db"))?;
        Ok(self
            .conn()
            .query_row(
                "SELECT epsilon, delta, exports FROM dp_ledger WHERE namespace = ?1",
                params![ns],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| MeshError("db"))?
            .unwrap_or((0.0, 0.0, 0)))
    }

    /// Charges one cross-tenant export to the namespace's privacy ledger (basic composition:
    /// epsilons and deltas add). Refuses, leaving the ledger unchanged, when the total would pass
    /// `[privacy] max_epsilon` or the receipt is malformed.
    ///
    /// Errors: `dp_receipt_invalid`, `dp_budget_exhausted`, `db`.
    pub fn dp_charge(&mut self, ns: &str, r: &DpReceipt) -> Result<f64> {
        if !(r.epsilon.is_finite()
            && r.epsilon > 0.0
            && r.delta > 0.0
            && r.delta < 1e-3
            && r.noise_multiplier > 0.0
            && r.clip_norm > 0.0)
        {
            return Err(MeshError("dp_receipt_invalid"));
        }
        let cap = self.config().privacy.max_epsilon;
        let (e, d, n) = self.dp_spent(ns)?;
        if e + r.epsilon > cap {
            self.audit(
                "dp_budget_refused",
                "",
                ns,
                serde_json::json!({"spent": e, "asked": r.epsilon, "cap": cap}),
            )?;
            return Err(MeshError("dp_budget_exhausted"));
        }
        let tx = self.conn_mut().transaction().map_err(|_| MeshError("db"))?;
        tx.execute(
            "INSERT INTO dp_ledger(namespace, epsilon, delta, exports) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(namespace) DO UPDATE SET epsilon = ?2, delta = ?3, exports = ?4",
            params![ns, e + r.epsilon, d + r.delta, n + 1],
        )
        .map_err(|_| MeshError("db"))?;
        tx.commit().map_err(|_| MeshError("db"))?;
        self.audit(
            "dp_charged",
            "",
            ns,
            serde_json::json!({"epsilon": r.epsilon, "total": e + r.epsilon}),
        )?;
        Ok(e + r.epsilon)
    }
}
