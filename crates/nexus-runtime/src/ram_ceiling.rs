// =============================================================================
// File: crates/nexus-runtime/src/ram_ceiling.rs
// Purpose: CAP-423 (fourth mode, Domain XI) - memory ceiling for slice-swarm plans. Before a
//          slice swarm (`M` concurrent `#B` slices sharing one core trunk, `fourth_mode.rs`) is
//          configured or a sweep is started, the runtime reads the physical RAM the OS reports as
//          available now and enforces
//
//              total_active_ram(M, #B)  <=  0.70 x available RAM
//
//          If the requested plan is larger, the slice width `#B` is halved (keeping the core
//          trunk no larger than the slice) until it fits; if the smallest slice (0.05B) still
//          does not fit, `M` is reduced; if one smallest slice does not fit either, the request
//          is refused with a clear error instead of letting the OS OOM-killer end the process.
//          The response says what was asked, what was granted and why.
// Inputs:  a `SliceSwarmConfig` from a request (validated by `compute_allocation`), the OS free
//          RAM reading (`nexus_ollama::big_model::mem_sample`).
// Outputs: `RamFit` (granted config + allocation + the numbers used), or an error.
// Trust boundaries: request JSON (already validated); OS memory counters (trusted).
// Security controls:
//   - CWE-400 / CWE-770 (allocation without limits) and NIST SC-6: plans are bounded by measured
//     free RAM; no unbounded plan reaches the sweep engine.
//   - Fail closed (NIST SC-24): unknown free RAM (0) refuses plans above the 1 GiB floor
//     instead of assuming plenty.
//   - CWE-20 / CWE-190: finite arithmetic only; the loop is bounded (at most 64 halvings and
//     `M` steps, `M` is already capped by `compute_allocation`).
// Dependencies: none new.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::{SliceSwarmAllocation, SliceSwarmConfig};
use serde::Serialize;

/// Fraction of available RAM a slice-swarm plan may use (encyclopedia CAP-423).
pub const CEILING_FRACTION: f64 = 0.70;
/// Smallest slice width the fitter will go down to, in billions of parameters.
pub const MIN_SLICE_B: f64 = 0.05;
/// Ceiling used when the OS cannot report free RAM (fail closed to a small budget).
pub const UNKNOWN_FREE_FALLBACK_MB: f64 = 1024.0;

/// Result of fitting a plan under the ceiling.
#[derive(Debug, Clone, Serialize)]
pub struct RamFit {
    /// The plan as requested.
    pub requested: SliceSwarmConfig,
    /// The plan granted (equal to `requested` when it fitted).
    pub granted: SliceSwarmConfig,
    /// Allocation of the granted plan.
    pub allocation: SliceSwarmAllocation,
    /// Available physical RAM used for the decision, MiB (`None` = the OS gave no reading).
    pub available_ram_mb: Option<f64>,
    /// The ceiling (`0.70 x available`), MiB.
    pub ceiling_mb: f64,
    /// RAM the requested plan would have needed, MiB.
    pub requested_ram_mb: f64,
    /// True when `#B` or `M` was reduced.
    pub scaled_down: bool,
}

/// Available physical RAM right now, MiB (`None` when the OS reports 0 / unknown).
pub fn available_ram_mb() -> Option<f64> {
    let s = nexus_ollama::big_model::mem_sample();
    (s.avail_phys > 0).then(|| s.avail_phys as f64 / (1024.0 * 1024.0))
}

/// Fits `cfg` under `CEILING_FRACTION x available_mb` (see the file header).
///
/// # Errors
/// `InvalidInput` when the requested plan itself is invalid, or when even one slice of
/// `MIN_SLICE_B` does not fit (the caller answers with a refusal instead of risking an OOM kill).
pub fn fit(cfg: &SliceSwarmConfig, available_mb: Option<f64>) -> Result<RamFit> {
    let requested_alloc = cfg.compute_allocation()?;
    // SECURITY: unknown free RAM -> small fixed budget, not "unlimited" (fail closed, SC-24).
    let avail = available_mb.filter(|v| v.is_finite() && *v > 0.0);
    let ceiling_mb = avail.unwrap_or(UNKNOWN_FREE_FALLBACK_MB) * CEILING_FRACTION;
    let mut granted = cfg.clone();
    let mut alloc = requested_alloc.clone();
    let mut steps = 0u32;
    while alloc.total_active_ram_mb > ceiling_mb {
        steps += 1;
        if steps > 128 {
            break;
        }
        if granted.slice_size_b > MIN_SLICE_B {
            // Halve the slice width; keep the shared core no larger than the slice.
            granted.slice_size_b = (granted.slice_size_b / 2.0).max(MIN_SLICE_B);
            granted.core_trunk_b = granted.core_trunk_b.min(granted.slice_size_b);
        } else if granted.concurrency_m > 1 {
            granted.concurrency_m -= 1;
        } else {
            break;
        }
        alloc = granted.compute_allocation()?;
    }
    if alloc.total_active_ram_mb > ceiling_mb {
        return Err(RuntimeError::InvalidInput(format!(
            "slice plan refused: even 1 x {MIN_SLICE_B}B needs {:.0} MiB, above the RAM ceiling of {:.0} MiB (70% of available RAM); free memory or use a smaller model",
            alloc.total_active_ram_mb, ceiling_mb
        )));
    }
    let scaled_down = granted != *cfg;
    Ok(RamFit {
        requested: cfg.clone(),
        granted,
        allocation: alloc,
        available_ram_mb: avail,
        ceiling_mb,
        requested_ram_mb: requested_alloc.total_active_ram_mb,
        scaled_down,
    })
}

/// [`fit`] with the RAM the OS reports as available now.
///
/// Domain XIV quality 16 (hardware proprioception backpressure): inside a call that asked for backpressure, the
/// layer's proprioception reading (RAM / thermal / battery headroom, `power_budget`) replaces the plain RAM probe and
/// its width factor shrinks the budget, so `#B` is stepped down further under load instead of risking an OOM kill.
pub fn fit_now(cfg: &SliceSwarmConfig) -> Result<RamFit> {
    let avail = crate::xiv_engine::proprio_available_mb().or_else(available_ram_mb);
    let factor = crate::xiv_engine::width_factor() as f64;
    // SECURITY: the factor only ever lowers the budget (0.25..=1.0), never raises it (CWE-770).
    fit(cfg, avail.map(|a| a * factor.clamp(0.25, 1.0)))
}
