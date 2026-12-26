//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/superposed_drafts.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: RTM-13 (RTM-D2 / RTM-D5): cost gate and slot planner for
//          superposed drafts ("give me k alternatives" and short completions),
//          gated by RTM-6 measured width costs `c(W)` (`batch_width.rs`).
// Inputs:  requested alternative count `k`, measured `width_cost_us` table from
//          `batch_width::measure_width_costs`, KV budget bytes per alternative,
//          and available RAM/KV budget.
// Outputs: `SuperposedDecision` (`Parallel` only when `c(k) < max_ratio * c(1)`
//          and memory fits; otherwise `Sequential` with an explicit reason).
// Security Controls:
//   - CWE-400 / CWE-770 (Resource Bounds): hard cap `MAX_SUPERPOSED_K = 8`;
//     saturating byte arithmetic prevents overflow (`CWE-190`).
//   - CWE-20 (Fail Closed): missing, zero, non-finite, or inverted width costs
//     fall back to sequential execution instead of risking latency spikes.
//   - RTM-D2: lossy or speculative parallel modes remain opt-in with explicit
//     cost ratios reported to the caller.
// Dependencies: std + serde only. No new crates.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Maximum number of superposed alternatives permitted in one call (`CWE-400`).
pub const MAX_SUPERPOSED_K: usize = 8;
/// Default RTM-13 acceptance ceiling: k alternatives must cost strictly less than 1.5x one answer.
pub const DEFAULT_MAX_COST_RATIO: f64 = 1.5;

/// Planner decision for a k-alternative draft request (`RTM-13`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SuperposedDecision {
    /// Run all `k` alternatives together in one superposed/batched forward pass.
    Parallel {
        k: usize,
        estimated_cost_ratio: f64,
        kv_bytes_reserved: u64,
    },
    /// Fall back to sequential decoding with an auditable reason.
    Sequential {
        k: usize,
        reason: &'static str,
        estimated_cost_ratio: Option<f64>,
    },
}

/// Evaluates whether `k` alternatives should run as superposed drafts using the `RTM-6`
/// width cost table (`width_cost_us[w]` = microseconds for width `w`, index 0 unused).
///
/// Fails closed to [`SuperposedDecision::Sequential`] whenever `k <= 1`, `k > MAX_SUPERPOSED_K`,
/// width measurements are missing/invalid, the measured ratio meets or exceeds `max_ratio`, or
/// the required KV cache exceeds `kv_budget_bytes`.
pub fn decide_superposed(
    k: usize,
    width_cost_us: &[u64],
    max_ratio: f64,
    kv_bytes_per_alt: u64,
    kv_budget_bytes: u64,
) -> SuperposedDecision {
    if k <= 1 {
        return SuperposedDecision::Sequential {
            k,
            reason: "single_alternative",
            estimated_cost_ratio: (k == 1).then_some(1.0),
        };
    }
    if k > MAX_SUPERPOSED_K {
        return SuperposedDecision::Sequential {
            k,
            reason: "exceeds_max_k",
            estimated_cost_ratio: None,
        };
    }
    if !max_ratio.is_finite() || max_ratio <= 1.0 {
        return SuperposedDecision::Sequential {
            k,
            reason: "invalid_cost_ceiling",
            estimated_cost_ratio: None,
        };
    }
    let Some(&c1) = width_cost_us.get(1) else {
        return SuperposedDecision::Sequential {
            k,
            reason: "missing_width_cost_baseline",
            estimated_cost_ratio: None,
        };
    };
    let Some(&ck) = width_cost_us.get(k) else {
        return SuperposedDecision::Sequential {
            k,
            reason: "missing_width_cost_entry",
            estimated_cost_ratio: None,
        };
    };
    if c1 == 0 || ck == 0 {
        return SuperposedDecision::Sequential {
            k,
            reason: "invalid_zero_width_cost",
            estimated_cost_ratio: None,
        };
    }
    let ratio = (ck as f64) / (c1 as f64);
    if !ratio.is_finite() || ratio >= max_ratio {
        return SuperposedDecision::Sequential {
            k,
            reason: "width_cost_too_high",
            estimated_cost_ratio: ratio.is_finite().then_some(ratio),
        };
    }
    let needed = kv_bytes_per_alt.saturating_mul(k as u64);
    if needed > kv_budget_bytes {
        return SuperposedDecision::Sequential {
            k,
            reason: "exceeds_kv_budget",
            estimated_cost_ratio: Some(ratio),
        };
    }
    SuperposedDecision::Parallel {
        k,
        estimated_cost_ratio: ratio,
        kv_bytes_reserved: needed,
    }
}

/// Picks the largest `k` in `2..=max_k` allowed by [`decide_superposed`], or `1` if none qualify.
pub fn best_superposed_k(
    max_k: usize,
    width_cost_us: &[u64],
    max_ratio: f64,
    kv_bytes_per_alt: u64,
    kv_budget_bytes: u64,
) -> usize {
    let cap = max_k.min(MAX_SUPERPOSED_K);
    for k in (2..=cap).rev() {
        if matches!(
            decide_superposed(
                k,
                width_cost_us,
                max_ratio,
                kv_bytes_per_alt,
                kv_budget_bytes
            ),
            SuperposedDecision::Parallel { .. }
        ) {
            return k;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_superposed_only_below_cost_ratio_and_within_kv_budget() {
        // c(1)=1000, c(2)=1150 (1.15x), c(3)=1420 (1.42x), c(4)=1800 (1.80x)
        let widths = [0, 1000, 1150, 1420, 1800];
        let d3 = decide_superposed(3, &widths, DEFAULT_MAX_COST_RATIO, 1024, 4096);
        assert_eq!(
            d3,
            SuperposedDecision::Parallel {
                k: 3,
                estimated_cost_ratio: 1.42,
                kv_bytes_reserved: 3072,
            }
        );
        // k=4 exceeds 1.5x ceiling -> sequential fallback with reason.
        assert_eq!(
            decide_superposed(4, &widths, DEFAULT_MAX_COST_RATIO, 1024, 8192),
            SuperposedDecision::Sequential {
                k: 4,
                reason: "width_cost_too_high",
                estimated_cost_ratio: Some(1.8),
            }
        );
        // KV budget too tight for k=3 -> sequential fallback, best_superposed_k picks 2.
        assert!(matches!(
            decide_superposed(3, &widths, DEFAULT_MAX_COST_RATIO, 1024, 2500),
            SuperposedDecision::Sequential {
                reason: "exceeds_kv_budget",
                ..
            }
        ));
        assert_eq!(
            best_superposed_k(4, &widths, DEFAULT_MAX_COST_RATIO, 1024, 2500),
            2
        );
        assert_eq!(
            best_superposed_k(4, &widths, DEFAULT_MAX_COST_RATIO, 1024, 8192),
            3
        );
    }

    #[test]
    fn fails_closed_on_missing_zero_overflow_or_excess_k() {
        assert!(matches!(
            decide_superposed(2, &[0, 100], DEFAULT_MAX_COST_RATIO, 1, 100),
            SuperposedDecision::Sequential {
                reason: "missing_width_cost_entry",
                ..
            }
        ));
        assert!(matches!(
            decide_superposed(2, &[0, 0, 100], DEFAULT_MAX_COST_RATIO, 1, 100),
            SuperposedDecision::Sequential {
                reason: "invalid_zero_width_cost",
                ..
            }
        ));
        assert!(matches!(
            decide_superposed(9, &[0; 10], DEFAULT_MAX_COST_RATIO, 1, 100),
            SuperposedDecision::Sequential {
                reason: "exceeds_max_k",
                ..
            }
        ));
        assert!(matches!(
            decide_superposed(2, &[0, 100, 120], f64::NAN, 1, 100),
            SuperposedDecision::Sequential {
                reason: "invalid_cost_ceiling",
                ..
            }
        ));
        assert!(matches!(
            decide_superposed(2, &[0, 100, 120], DEFAULT_MAX_COST_RATIO, u64::MAX, 100),
            SuperposedDecision::Sequential {
                reason: "exceeds_kv_budget",
                ..
            }
        ));
        assert_eq!(
            best_superposed_k(4, &[0, 100, 160, 220], DEFAULT_MAX_COST_RATIO, 1, 100),
            1
        );
    }
}
