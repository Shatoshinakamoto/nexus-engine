// =============================================================================
// Security references in this file: CWE-400, CWE-682, CWE-532, CWE-190 (cited in the comments below).
//
// File: crates/nexus-runtime/src/xiv_epistemic.rs
// Purpose: per-group uncertainty estimators for the Domain XIV epistemic profile rows (CAP-1857..1864, 2026-12-12).
//   The quality layer (xiv_layer.rs, `x-nexus-epistemic: 1`) hands each request an `EpistemicSlot`; the routes of a group
//   record one `HopUncertainty` measured from their own slices, and the layer adds it to the caller's incoming bound.
//     - Sweep group (`sweeps/start`, `/pause`, `/resume`, `GET /heatmap`): the visited slices are a sample without
//       replacement of the repository's slices; findings per slice are modelled as Poisson. Aleatoric = per-slice rate
//       (Poisson variance), epistemic = variance of the rate estimate with the finite-population correction, so it falls
//       to exactly 0 at full coverage. Calibrated: `xiv_layer_epistemic_sweep_state_growth` (tests/fourth_mode_xiv_layer.rs)
//       checks empirical 95% coverage in 2,000 simulated repositories, for one hop and a two-hop pipeline.
//     - Branch group (`state/fork`, `/revert`, `/diff`, `/merge`): the branches' SSM state vectors are the slices;
//       epistemic = mean per-dimension population variance across branches (`uncertainty::vector_divergence`), aleatoric =
//       mean per-dimension variance of each branch's latent scratchpad rows (its own noise).
//     - Slicer group (`slices/configure`, `models/carve`, row CAP-1857):
//         configure: the plan visits n = min(M, ceil((total - trunk) / #B)) slices per cycle out of N; a one-cycle answer's
//         finding rate is a sample proportion without replacement, so its variance is at most 0.25 / n * (N - n) / (N - 1)
//         (worst case p = 0.5). Reported as a bound (model `plan-fpc-bound`); a simulation in the test checks it covers.
//         carve: Monte Carlo over seeded isotropic probe inputs x ~ N(0, I / d_model). Epistemic = mean squared output gap
//         between the full ternary parent FFN and the carved cells (what the carved model does not know), aleatoric = mean
//         squared gap between the float FFN and the ternary parent (quantization residual, irreducible at this precision).
//         The test checks the estimate against fresh held-out probes. ASSUMPTION: isotropic inputs (the route has no
//         in-domain activations); stated in the answer's model name `carve-truncation-mc`.
//     - Cell group (`growth/consolidate`, `/unlearn`, `GET /growth/stacktrace/{id}`): in xiv_growth.rs (BALD over the
//       answer votes of the activated micro-cells), using `uncertainty::decompose_categorical`.
// Inputs: engine state already held by the handlers (no caller input reaches these functions directly).
// Outputs: `HopUncertainty` values; nothing is persisted.
// Security: pure arithmetic on bounded engine state (CWE-400: at most 4096 branches via `uncertainty::MAX_SLICES`);
//   non-finite results are dropped by `EpistemicSlot::record` (CWE-682); no text reaches headers (CWE-532).
// Dependencies: crate::uncertainty (shared module, no new crate).
// =============================================================================

use crate::xiv_layer::HopUncertainty;

/// Sweep group estimator: `visited` of `total` slices were read and produced `findings` findings in all.
///
/// Mean = findings per slice. Aleatoric = max(rate, 0.5 / visited) (Poisson variance per slice, with a Jeffreys floor so an
/// empty result is not certainty). Epistemic = aleatoric / visited * (total - visited) / (total - 1). With nothing visited
/// the rate is unknown: mean 0, aleatoric 0.5, epistemic 0.5.
pub fn sweep_hop(visited: usize, total: usize, findings: usize) -> HopUncertainty {
    if visited == 0 || total == 0 {
        return HopUncertainty {
            mean: 0.0,
            aleatoric: 0.5,
            epistemic: 0.5,
            slices: 0,
            model: "sweep-poisson-fpc",
        };
    }
    let n = visited.min(total) as f64;
    let rate = findings as f64 / n;
    let var = rate.max(0.5 / n);
    let fpc = if total > 1 {
        (total as f64 - n) / (total as f64 - 1.0)
    } else {
        0.0
    };
    HopUncertainty {
        mean: rate,
        aleatoric: var,
        epistemic: var / n * fpc.max(0.0),
        slices: visited,
        model: "sweep-poisson-fpc",
    }
}

/// Branch group estimator over the given commits (SSM state vector + latent scratchpad rows each).
///
/// Returns `None` when the states are empty or of different lengths (the answer then says `unavailable`).
pub fn branch_hop(branches: &[(&[f32], &[Vec<f32>])]) -> Option<HopUncertainty> {
    let states: Vec<Vec<f32>> = branches.iter().map(|(s, _)| s.to_vec()).collect();
    let d = states.first()?.len();
    let noise: Vec<f64> = branches
        .iter()
        .map(|(_, rows)| {
            let rows: Vec<&Vec<f32>> = rows
                .iter()
                .filter(|r| r.len() == d && r.iter().all(|x| x.is_finite()))
                .collect();
            if rows.len() < 2 {
                return 0.0;
            }
            let k = rows.len() as f64;
            (0..d)
                .map(|j| {
                    let m = rows.iter().map(|r| r[j] as f64).sum::<f64>() / k;
                    rows.iter().map(|r| (r[j] as f64 - m).powi(2)).sum::<f64>() / k
                })
                .sum::<f64>()
                / d as f64
        })
        .collect();
    let u = crate::uncertainty::vector_divergence(&states, Some(&noise)).ok()?;
    Some(HopUncertainty {
        mean: u.mean,
        aleatoric: u.aleatoric,
        epistemic: u.epistemic,
        slices: branches.len(),
        model: "branch-divergence",
    })
}

/// Slicer group, `slices/configure`: worst-case variance bound of the finding rate after one cycle of the plan.
///
/// `n` = slices visited per cycle (M, capped at N), `N` = ceil((total - trunk) / #B) slices. Mean = n / N (coverage per
/// cycle). Aleatoric = 0.25 (Bernoulli worst case per slice). Epistemic = 0.25 / n * (N - n) / (N - 1), 0 at full
/// coverage. Returns `None` for a degenerate plan (no slice).
pub fn plan_hop(total_b: f64, trunk_b: f64, slice_b: f64, m: usize) -> Option<HopUncertainty> {
    if !(total_b.is_finite() && trunk_b.is_finite() && slice_b.is_finite())
        || slice_b <= 0.0
        || m == 0
    {
        return None;
    }
    let body = (total_b - trunk_b).max(0.0);
    // SECURITY: the slice count is bounded before the cast (CWE-190); plans are already RAM-fitted by the handler.
    let big_n = (body / slice_b).ceil().clamp(1.0, 1e12);
    let n = (m as f64).min(big_n);
    let fpc = if big_n > 1.0 {
        (big_n - n) / (big_n - 1.0)
    } else {
        0.0
    };
    Some(HopUncertainty {
        mean: n / big_n,
        aleatoric: 0.25,
        epistemic: 0.25 / n * fpc.max(0.0),
        slices: n as usize,
        model: "plan-fpc-bound",
    })
}

/// Deterministic standard-normal stream (SplitMix64 + Box-Muller); probes are reproducible, not secret.
pub(crate) struct ProbeRng(u64);

impl ProbeRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub(crate) fn normal(&mut self) -> f64 {
        let u1 = ((self.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
        let u2 = ((self.next_u64() >> 11) as f64) / (1u64 << 53) as f64;
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
}

/// Float SwiGLU FFN reference: y[m] = sum_k down[m * d_ff + k] * silu(gate_k . x) * (up_k . x).
pub(crate) fn ffn_float(
    x: &[f32],
    gate: &[f32],
    up: &[f32],
    down: &[f32],
    d_model: usize,
    d_ff: usize,
) -> Vec<f64> {
    let mut y = vec![0f64; d_model];
    for k in 0..d_ff {
        let (g, u) = (
            &gate[k * d_model..(k + 1) * d_model],
            &up[k * d_model..(k + 1) * d_model],
        );
        let gx: f64 = g.iter().zip(x).map(|(a, b)| *a as f64 * *b as f64).sum();
        let ux: f64 = u.iter().zip(x).map(|(a, b)| *a as f64 * *b as f64).sum();
        let h = gx / (1.0 + (-gx).exp()) * ux;
        for (m, ym) in y.iter_mut().enumerate() {
            *ym += down[m * d_ff + k] as f64 * h;
        }
    }
    y
}

/// Probe count for the carve estimator (bounded work: probes x 3 x d_model x d_ff, d_model x d_ff <= 1,048,576; CWE-400).
pub const CARVE_PROBES: usize = 32;

/// Seed of the carve estimator's probes (tests draw held-out probes from other seeds).
pub const CARVE_SEED: u64 = 0x1857_ca7e;

/// Mean squared gaps over `probes` seeded probes: (truncation = parent vs carved, quantization = float vs parent,
/// carved energy, parent energy). `None` when a cell fails to execute (tampered cell, shape mismatch).
#[allow(clippy::too_many_arguments)]
pub fn carve_gaps(
    parent: &[nexus_ollama::safetensors_nx::CellMajorMicroCell],
    carved_idx: &[usize],
    gate: &[f32],
    up: &[f32],
    down: &[f32],
    d_model: usize,
    d_ff: usize,
    seed: u64,
    probes: usize,
) -> Option<(f64, f64, f64, f64)> {
    let all: Vec<usize> = (0..parent.len()).collect();
    // Same accumulation order as the parent pass, so a carve that keeps every cell has a gap of exactly 0.
    let mut carved_idx = carved_idx.to_vec();
    carved_idx.sort_unstable();
    carved_idx.dedup();
    let carved_idx = &carved_idx[..];
    let mut rng = ProbeRng::new(seed);
    let sd = 1.0 / (d_model as f64).sqrt();
    let (mut trunc, mut quant, mut e_c, mut e_p) = (0f64, 0f64, 0f64, 0f64);
    for _ in 0..probes {
        let x: Vec<f32> = (0..d_model).map(|_| (rng.normal() * sd) as f32).collect();
        let yf = ffn_float(&x, gate, up, down, d_model, d_ff);
        let yp = nexus_ollama::safetensors_nx::execute_cell_major_swiglu(&x, parent, &all).ok()?;
        let yc = if carved_idx.is_empty() {
            vec![0f32; d_model]
        } else {
            nexus_ollama::safetensors_nx::execute_cell_major_swiglu(&x, parent, carved_idx).ok()?
        };
        for m in 0..d_model {
            let (p, c) = (yp[m] as f64, yc[m] as f64);
            trunc += (p - c).powi(2);
            quant += (yf[m] - p).powi(2);
            e_c += c * c;
            e_p += p * p;
        }
    }
    let k = (probes * d_model) as f64;
    Some((trunc / k, quant / k, e_c / k, e_p / k))
}

/// Slicer group, `models/carve`: mean = share of the parent's output energy the carved cells keep, epistemic = mean squared
/// truncation gap, aleatoric = mean squared quantization residual (see the file header).
#[allow(clippy::too_many_arguments)]
pub fn carve_hop(
    parent: &[nexus_ollama::safetensors_nx::CellMajorMicroCell],
    carved_idx: &[usize],
    gate: &[f32],
    up: &[f32],
    down: &[f32],
    d_model: usize,
    d_ff: usize,
) -> Option<HopUncertainty> {
    let (trunc, quant, e_c, e_p) = carve_gaps(
        parent,
        carved_idx,
        gate,
        up,
        down,
        d_model,
        d_ff,
        CARVE_SEED,
        CARVE_PROBES,
    )?;
    let kept = if e_p > 0.0 {
        (e_c / e_p).clamp(0.0, 1.0)
    } else {
        1.0
    };
    Some(HopUncertainty {
        mean: kept,
        aleatoric: quant,
        epistemic: trunc,
        slices: carved_idx.len(),
        model: "carve-truncation-mc",
    })
}
