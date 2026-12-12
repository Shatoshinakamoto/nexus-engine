// =============================================================================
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
        return HopUncertainty { mean: 0.0, aleatoric: 0.5, epistemic: 0.5, slices: 0, model: "sweep-poisson-fpc" };
    }
    let n = visited.min(total) as f64;
    let rate = findings as f64 / n;
    let var = rate.max(0.5 / n);
    let fpc = if total > 1 { (total as f64 - n) / (total as f64 - 1.0) } else { 0.0 };
    HopUncertainty { mean: rate, aleatoric: var, epistemic: var / n * fpc.max(0.0), slices: visited, model: "sweep-poisson-fpc" }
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
            let rows: Vec<&Vec<f32>> = rows.iter().filter(|r| r.len() == d && r.iter().all(|x| x.is_finite())).collect();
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
    Some(HopUncertainty { mean: u.mean, aleatoric: u.aleatoric, epistemic: u.epistemic, slices: branches.len(), model: "branch-divergence" })
}
