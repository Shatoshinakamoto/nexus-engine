//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/flow_matching_schedule.rs
// Purpose: OGEC-8 — rectified-flow Euler / midpoint timestep schedules and DiT
//          token-skipping budget gate (pure deterministic math, zero unsafe).
// Inputs / trust boundaries: Caller-provided step count, shift factor, and
//          token-skip ratios are UNTRUSTED and validated before allocation.
// Security controls:
//   - CWE-20 / CWE-400: step count capped to `MAX_FLOW_STEPS` (256), finite
//     shift/ratio bounds enforced; fails closed on NaN/Inf/out-of-range inputs.
//   - NIST SP 800-53 SI-10 / SC-5; OWASP ASVS L2 V5.1.
// Dependencies: `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Rectified-flow sampler schedules and DiT token-skipping gate (`OGEC-8`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum diffusion/flow steps accepted per schedule (`CWE-400`).
pub const MAX_FLOW_STEPS: usize = 256;
/// Maximum allowed shift factor for Flux/SD3 resolution-aware schedules.
pub const MAX_SHIFT: f64 = 12.0;

/// Errors returned by schedule generation and token-skipping policy checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FlowError {
    #[error("step count must be in 1..={MAX_FLOW_STEPS}")]
    InvalidStepCount,
    #[error("shift must be finite and in [0.1, {MAX_SHIFT}]")]
    InvalidShift,
    #[error("threshold or ratio must be finite and in [0.0, 1.0]")]
    InvalidRatio,
}

/// Numerical ODE integrator choice for rectified flow matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowSolver {
    Euler,
    Midpoint,
}

/// One integration interval from `sigma_from` down to `sigma_to`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FlowStep {
    pub index: usize,
    pub sigma_from: f64,
    pub sigma_to: f64,
    pub dt: f64,
    pub solver: FlowSolver,
}

/// Builds a monotonically decreasing shifted rectified-flow schedule (`1.0 -> 0.0`).
/// Uses the Flux/SD3 time-shift transform `sigma' = (shift * sigma) / (1 + (shift - 1) * sigma)`.
pub fn build_flow_schedule(
    steps: usize,
    shift: f64,
    solver: FlowSolver,
) -> Result<Vec<FlowStep>, FlowError> {
    // SECURITY: bound step count and reject non-finite/out-of-range shift (CWE-20, CWE-400).
    if steps == 0 || steps > MAX_FLOW_STEPS {
        return Err(FlowError::InvalidStepCount);
    }
    if !shift.is_finite() || !(0.1..=MAX_SHIFT).contains(&shift) {
        return Err(FlowError::InvalidShift);
    }
    let apply_shift = |s: f64| -> f64 { (shift * s) / (1.0 + (shift - 1.0) * s) };
    let mut out = Vec::with_capacity(steps);
    for i in 0..steps {
        let raw_from = 1.0 - (i as f64) / (steps as f64);
        let raw_to = 1.0 - ((i + 1) as f64) / (steps as f64);
        let sigma_from = apply_shift(raw_from);
        let sigma_to = apply_shift(raw_to);
        out.push(FlowStep {
            index: i,
            sigma_from,
            sigma_to,
            dt: sigma_to - sigma_from,
            solver,
        });
    }
    Ok(out)
}

/// Decides how many DiT tokens may be skipped at `step_index` without exceeding
/// `max_skip_ratio`, never skipping on step `0` or the final refinement step.
pub fn allow_dit_token_skip(
    step_index: usize,
    total_steps: usize,
    token_count: usize,
    low_change_fraction: f64,
    max_skip_ratio: f64,
) -> Result<usize, FlowError> {
    if total_steps == 0 || total_steps > MAX_FLOW_STEPS {
        return Err(FlowError::InvalidStepCount);
    }
    if !low_change_fraction.is_finite()
        || !max_skip_ratio.is_finite()
        || !(0.0..=1.0).contains(&low_change_fraction)
        || !(0.0..=1.0).contains(&max_skip_ratio)
    {
        return Err(FlowError::InvalidRatio);
    }
    if token_count == 0 || step_index == 0 || step_index + 1 >= total_steps {
        return Ok(0);
    }
    let eff = low_change_fraction.min(max_skip_ratio);
    Ok(((token_count as f64) * eff).floor() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shifted_schedule_is_strictly_decreasing_and_bounded() {
        let s = build_flow_schedule(8, 3.0, FlowSolver::Midpoint).unwrap();
        assert_eq!(s.len(), 8);
        assert!((s[0].sigma_from - 1.0).abs() < 1e-12);
        assert!(s[7].sigma_to.abs() < 1e-12);
        for st in &s {
            assert!(st.sigma_from > st.sigma_to && st.dt < 0.0);
        }
        assert_eq!(
            build_flow_schedule(0, 1.0, FlowSolver::Euler),
            Err(FlowError::InvalidStepCount)
        );
        assert_eq!(
            build_flow_schedule(MAX_FLOW_STEPS + 1, 1.0, FlowSolver::Euler),
            Err(FlowError::InvalidStepCount)
        );
        assert_eq!(
            build_flow_schedule(4, f64::NAN, FlowSolver::Euler),
            Err(FlowError::InvalidShift)
        );
    }

    #[test]
    fn token_skip_preserves_first_and_last_steps() {
        assert_eq!(allow_dit_token_skip(0, 8, 1024, 0.9, 0.5).unwrap(), 0);
        assert_eq!(allow_dit_token_skip(7, 8, 1024, 0.9, 0.5).unwrap(), 0);
        assert_eq!(allow_dit_token_skip(3, 8, 1024, 0.8, 0.35).unwrap(), 358);
        assert_eq!(
            allow_dit_token_skip(3, 8, 1024, 1.2, 0.35),
            Err(FlowError::InvalidRatio)
        );
    }
}
