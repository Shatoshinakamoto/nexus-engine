// =============================================================================
// File: crates/nexus-runtime/src/superposed_drafts.rs
// Purpose: RTM-13: several answers to one prompt. One prompt pass, `k` forks with
//          their own seeds, one batched pass per step. Used by
//          `POST /v1/nexus/alternatives` (`alternatives_route.rs`).
// Inputs:  prompt tokens, sampling settings, one seed per answer.
// Outputs: one `GenerationResult` per seed, each equal to its own serial run.
// Security Controls:
//   - CWE-400 / CWE-770 (Resource Bounds): at most `MAX_SUPERPOSED_K` answers.
//   - A cancelled request stops at the next token (NIST SC-5).
//   - The width-cost planner below (`decide_superposed`) falls back to sequential on missing or invalid costs
//     (CWE-20). The route does not call it; `superposed_and_self_consistency.rs` does.
// Dependencies: std, serde and the engine. No new crates.
// =============================================================================

use crate::engine::{BatchToken, GenerationResult, InferenceState, NexusEngine, SpecOptions};
use crate::error::{Result, RuntimeError};
use crate::sampler::GenParams;
use serde::{Deserialize, Serialize};

/// Maximum number of superposed alternatives permitted in one call (`CWE-400`).
pub const MAX_SUPERPOSED_K: usize = 8;

/// `k` answers to one prompt, and what making them cost (`RTM-13`).
#[derive(Debug, Clone)]
pub struct Alternatives {
    /// One result per seed, in the order of the seeds.
    pub results: Vec<GenerationResult>,
    /// True when the answers shared decode passes; false when they ran one after another from the shared prompt.
    pub batched: bool,
    /// Milliseconds spent reading the prompt (once for all answers).
    pub prefill_ms: f64,
    /// Milliseconds spent writing all answers.
    pub decode_ms: f64,
}

/// Writes one answer per seed to the same prompt. The prompt is read once; the answers then share every decode pass,
/// which reads each weight once for all of them. Each answer is bit-identical to a request with its own seed, so this
/// is a pure cost choice. Models without batched passes (recurrent layers, a tensor on the GPU) write the answers one
/// after another, still from the shared prompt.
///
/// # Errors
/// `InvalidInput` for no seeds or more than [`MAX_SUPERPOSED_K`] (`CWE-400`); a cancelled request; engine errors.
pub fn run_alternatives(
    engine: &NexusEngine,
    prompt_ids: Vec<u32>,
    params: &GenParams,
    seeds: &[u64],
) -> Result<Alternatives> {
    // SECURITY: every answer holds its own KV, so their number is capped before anything is allocated (CWE-770).
    if seeds.is_empty() || seeds.len() > MAX_SUPERPOSED_K {
        return Err(RuntimeError::InvalidInput(format!(
            "ask for 1 to {MAX_SUPERPOSED_K} alternatives"
        )));
    }
    let t0 = std::time::Instant::now();
    let mut base = engine.begin_session(prompt_ids, params, SpecOptions::off())?;
    while !base.prefill(usize::MAX)? {}
    let prefill_ms = t0.elapsed().as_secs_f64() * 1e3;
    let mut sessions = seeds
        .iter()
        .map(|&s| base.fork_with_seed(s))
        .collect::<Result<Vec<_>>>()?;
    drop(base);
    let t1 = std::time::Instant::now();
    let batched = sessions.len() > 1 && engine.batched_forward_supported();
    let mut quiet = |_: u32, _: &str| true;
    if batched {
        loop {
            // SECURITY: a client that has gone stops all answers at the next token (CWE-400).
            if crate::request_cancel::requested() {
                return Err(crate::request_cancel::cancelled_error());
            }
            let mut plans = Vec::with_capacity(sessions.len());
            for (i, s) in sessions.iter_mut().enumerate() {
                if let Some(p) = s.begin_step(&mut quiet)? {
                    plans.push((i, p));
                }
            }
            if plans.is_empty() {
                break;
            }
            // Without speculation every plan is one token.
            let items: Vec<BatchToken> = plans
                .iter()
                .enumerate()
                .map(|(slot, (_, p))| BatchToken {
                    state: slot,
                    token: p.tokens[0],
                    pos: p.pos,
                    want_logits: true,
                })
                .collect();
            let logits = {
                let mut states: Vec<&mut InferenceState> = sessions
                    .iter_mut()
                    .enumerate()
                    .filter(|(i, _)| plans.iter().any(|(j, _)| j == i))
                    .map(|(_, s)| s.state_mut())
                    .collect();
                engine.forward_batch(&mut states, &items)?
            };
            for ((i, plan), l) in plans.into_iter().zip(logits) {
                let l =
                    l.ok_or_else(|| RuntimeError::Format("batched step gave no logits".into()))?;
                sessions[i].complete_step(plan, vec![l], &mut quiet)?;
            }
        }
    } else {
        for s in &mut sessions {
            while !s.is_done() {
                if crate::request_cancel::requested() {
                    return Err(crate::request_cancel::cancelled_error());
                }
                s.step(&mut quiet)?;
            }
        }
    }
    Ok(Alternatives {
        results: sessions.into_iter().map(|s| s.finish(&mut quiet)).collect(),
        batched,
        prefill_ms,
        decode_ms: t1.elapsed().as_secs_f64() * 1e3,
    })
}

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
