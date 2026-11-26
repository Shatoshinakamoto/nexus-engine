// =============================================================================
// File: crates/nexus-runtime/src/speculative.rs
// Purpose: `NXLLM` Phase `N3` Lossless Draft-Verify Speculative Decoding &
//          Phase `N10` (`EXP-N10-03`) Early-Exit Self-Speculation Verifier
//          (`docs/roadmap/NXLLM-ROADMAP.md` §N3 & §N10).
//          Implements exact Leviathan et al. (2023) / Chen et al. (2023)
//          rejection sampling so speculative verification preserves the EXACT
//          target model output distribution for both greedy (`T = 0`) and
//          stochastic (`T > 0`) decoding, plus an adaptive `k`-step controller
//          tracking rolling token acceptance rate `alpha`.
// Inputs:  Draft token IDs + draft probability distributions, target model
//          logits/probabilities over `[0..=k]`, and deterministic PRNG uniform
//          samples `u in [0, 1)`.
// Outputs: Accepted token sequence (`1..=k+1` tokens per target forward pass!)
//          and updated rolling acceptance telemetry.
// Trust boundary: Internal inference engine probabilities/logits (NaN/Inf/empty
//                 distributions rejected cleanly).
// Security controls:
//   - CWE-369 / CWE-682: Rejects empty vocabularies, out-of-range token IDs,
//     and non-finite logits/probabilities; clamps numerically underflowed
//     denominators safely without panicking.
// Dependencies: `serde`, `serde_json`.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Configuration for `N3` external draft-model or `N10` early-exit self-drafting
/// (`EXP-N10-03`: shallow `L_exit = round(exit_layer_fraction * n_layers)`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeculativeDecodeConfig {
    pub draft_k: usize,
    pub min_draft_k: usize,
    pub max_draft_k: usize,
    /// When `Some(frac)` (`0.25..=0.75`), uses shallow early-exit self-speculation (`N10`).
    pub self_draft_exit_fraction: Option<f32>,
}

impl Default for SpeculativeDecodeConfig {
    fn default() -> Self {
        Self {
            draft_k: 4,
            min_draft_k: 1,
            max_draft_k: 8,
            self_draft_exit_fraction: Some(0.5),
        }
    }
}

/// Rolling telemetry & adaptive lookahead controller (`N3` / `EXP-N10-03`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SpeculativeTelemetry {
    pub steps: u64,
    pub proposed_draft_tokens: u64,
    pub accepted_draft_tokens: u64,
    pub bonus_tokens_emitted: u64,
    pub rolling_acceptance_rate: f32,
}

impl SpeculativeTelemetry {
    pub fn record_step(&mut self, proposed: usize, accepted_from_draft: usize, emitted_bonus: bool) {
        self.steps += 1;
        self.proposed_draft_tokens += proposed as u64;
        self.accepted_draft_tokens += accepted_from_draft as u64;
        if emitted_bonus {
            self.bonus_tokens_emitted += 1;
        }
        if self.proposed_draft_tokens > 0 {
            self.rolling_acceptance_rate =
                (self.accepted_draft_tokens as f64 / self.proposed_draft_tokens as f64) as f32;
        }
    }

    /// Adapts `draft_k` based on rolling acceptance rate `alpha`:
    /// increases lookahead when `alpha >= 0.75`, decreases when `alpha < 0.35`.
    pub fn recommend_draft_k(&self, cfg: &SpeculativeDecodeConfig) -> usize {
        if self.steps < 4 {
            return cfg.draft_k.clamp(cfg.min_draft_k, cfg.max_draft_k);
        }
        if self.rolling_acceptance_rate >= 0.75 {
            (cfg.draft_k + 1).min(cfg.max_draft_k)
        } else if self.rolling_acceptance_rate < 0.35 {
            cfg.draft_k.saturating_sub(1).max(cfg.min_draft_k)
        } else {
            cfg.draft_k.clamp(cfg.min_draft_k, cfg.max_draft_k)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculativeStepOutcome {
    /// Sequence of `1..=k+1` verified tokens guaranteed to follow `p_target`.
    pub emitted_tokens: Vec<usize>,
    /// Number of drafted tokens (`0..=k`) that were accepted before rejection/bonus.
    pub accepted_draft_count: usize,
}

/// Greedy (`temperature == 0`) fast-path verifier: accepts drafted tokens while
/// `draft_tokens[i] == argmax(target_logits[i])`, then appends the target's
/// exact greedy token at the first mismatch (or bonus position `k` when all `k`
/// drafted tokens match!).
pub fn verify_greedy_speculative_step(
    draft_tokens: &[usize],
    target_logits_per_pos: &[Vec<f32>],
) -> Result<SpeculativeStepOutcome, String> {
    let k = draft_tokens.len();
    if target_logits_per_pos.len() != k + 1 {
        return Err(format!(
            "target_logits_per_pos length {} must equal draft_k + 1 ({})",
            target_logits_per_pos.len(),
            k + 1
        ));
    }
    let mut emitted = Vec::with_capacity(k + 1);
    let mut accepted = 0usize;
    for i in 0..k {
        let target_best = argmax_finite(&target_logits_per_pos[i])?;
        if draft_tokens[i] == target_best {
            emitted.push(draft_tokens[i]);
            accepted += 1;
        } else {
            emitted.push(target_best);
            return Ok(SpeculativeStepOutcome {
                emitted_tokens: emitted,
                accepted_draft_count: accepted,
            });
        }
    }
    // All `k` draft tokens matched! Emit target's bonus token `k + 1` for free!
    let bonus = argmax_finite(&target_logits_per_pos[k])?;
    emitted.push(bonus);
    Ok(SpeculativeStepOutcome {
        emitted_tokens: emitted,
        accepted_draft_count: accepted,
    })
}

/// Stochastic lossless rejection-sampling verifier (Leviathan et al., ICML 2023):
/// - Accepts `x_i = draft_tokens[i]` with probability `min(1, p_target(x_i) / p_draft(x_i))`
/// - On first rejection at `i`, samples replacement token from the normalized
///   residual distribution `norm(max(0, p_target_i - p_draft_i))`
/// - If all `k` tokens are accepted, samples bonus token `k` directly from `p_target_k`.
pub fn verify_stochastic_speculative_step(
    draft_tokens: &[usize],
    draft_probs_per_pos: &[Vec<f32>],
    target_probs_per_pos: &[Vec<f32>],
    uniform_accept_samples: &[f32],
    uniform_resample: f32,
) -> Result<SpeculativeStepOutcome, String> {
    let k = draft_tokens.len();
    if draft_probs_per_pos.len() != k
        || target_probs_per_pos.len() != k + 1
        || uniform_accept_samples.len() < k
    {
        return Err("mismatched speculative probability array lengths".to_string());
    }
    let vocab = target_probs_per_pos[0].len();
    if vocab == 0 {
        return Err("empty vocabulary in speculative verifier".to_string());
    }

    let mut emitted = Vec::with_capacity(k + 1);
    let mut accepted = 0usize;

    for i in 0..k {
        let tok = draft_tokens[i];
        if tok >= vocab
            || draft_probs_per_pos[i].len() != vocab
            || target_probs_per_pos[i].len() != vocab
        {
            return Err("token id or probability vector out of vocabulary bounds".to_string());
        }
        let q_x = draft_probs_per_pos[i][tok].max(0.0);
        let p_x = target_probs_per_pos[i][tok].max(0.0);
        let accept_prob = if q_x <= 1e-12 {
            if p_x > 0.0 {
                1.0
            } else {
                0.0
            }
        } else {
            (p_x / q_x).min(1.0)
        };

        let u = uniform_accept_samples[i].clamp(0.0, 0.999_999_94);
        if u < accept_prob {
            emitted.push(tok);
            accepted += 1;
        } else {
            // Sample from residual `norm(max(0, p - q))`.
            let mut residual = vec![0.0f32; vocab];
            let mut sum = 0.0f64;
            for v in 0..vocab {
                let diff = (target_probs_per_pos[i][v] - draft_probs_per_pos[i][v]).max(0.0);
                residual[v] = diff;
                sum += f64::from(diff);
            }
            let replacement = if sum > 1e-12 {
                sample_categorical_unnormalized(&residual, sum, uniform_resample)
            } else {
                sample_categorical_normalized(&target_probs_per_pos[i], uniform_resample)?
            };
            emitted.push(replacement);
            return Ok(SpeculativeStepOutcome {
                emitted_tokens: emitted,
                accepted_draft_count: accepted,
            });
        }
    }

    // All `k` draft tokens accepted — sample bonus token from `target_probs_per_pos[k]`.
    if target_probs_per_pos[k].len() != vocab {
        return Err("bonus target probability vector length mismatch".to_string());
    }
    let bonus = sample_categorical_normalized(&target_probs_per_pos[k], uniform_resample)?;
    emitted.push(bonus);
    Ok(SpeculativeStepOutcome {
        emitted_tokens: emitted,
        accepted_draft_count: accepted,
    })
}

fn argmax_finite(logits: &[f32]) -> Result<usize, String> {
    if logits.is_empty() {
        return Err("empty logits slice".to_string());
    }
    let mut best_idx = 0usize;
    let mut best_val = f32::NEG_INFINITY;
    for (idx, &v) in logits.iter().enumerate() {
        if !v.is_finite() {
            return Err("non-finite logit in speculative verifier".to_string());
        }
        if v > best_val {
            best_val = v;
            best_idx = idx;
        }
    }
    Ok(best_idx)
}

fn sample_categorical_normalized(probs: &[f32], u: f32) -> Result<usize, String> {
    let sum: f64 = probs.iter().map(|&x| f64::from(x.max(0.0))).sum();
    if sum <= 0.0 || !sum.is_finite() {
        return Err("invalid target probability distribution".to_string());
    }
    Ok(sample_categorical_unnormalized(probs, sum, u))
}

fn sample_categorical_unnormalized(weights: &[f32], sum: f64, u: f32) -> usize {
    let target = f64::from(u.clamp(0.0, 0.999_999_94)) * sum;
    let mut acc = 0.0f64;
    let mut last_nonzero = 0usize;
    for (idx, &w) in weights.iter().enumerate() {
        let wf = f64::from(w.max(0.0));
        if wf > 0.0 {
            last_nonzero = idx;
            acc += wf;
            if target < acc {
                return idx;
            }
        }
    }
    last_nonzero
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greedy_verifier_emits_bonus_on_full_match_and_truncates_on_mismatch() {
        let draft = vec![2, 4, 1];
        let target_all_match = vec![
            vec![0.0, 0.1, 5.0, 0.2, 0.0],
            vec![0.0, 0.1, 0.0, 0.2, 4.0],
            vec![0.0, 3.5, 0.0, 0.2, 0.0],
            vec![0.0, 0.0, 0.0, 9.0, 0.0], // bonus token 3!
        ];
        let out = verify_greedy_speculative_step(&draft, &target_all_match).unwrap();
        assert_eq!(out.accepted_draft_count, 3);
        assert_eq!(out.emitted_tokens, vec![2, 4, 1, 3]);

        let mut mismatch_at_1 = target_all_match.clone();
        mismatch_at_1[1] = vec![8.0, 0.0, 0.0, 0.0, 0.0]; // target wants 0 instead of 4
        let out2 = verify_greedy_speculative_step(&draft, &mismatch_at_1).unwrap();
        assert_eq!(out2.accepted_draft_count, 1);
        assert_eq!(out2.emitted_tokens, vec![2, 0]);
    }

    #[test]
    fn stochastic_verifier_resamples_from_positive_residual_on_rejection() {
        let draft = vec![0];
        let q = vec![vec![0.9, 0.1]];
        let p = vec![vec![0.2, 0.8], vec![0.5, 0.5]];
        // Accept prob for token 0 is `0.2 / 0.9 = 0.2222`; u = 0.8 rejects -> residual is `[0.0, 0.7]` -> must pick token 1!
        let out = verify_stochastic_speculative_step(&draft, &q, &p, &[0.8], 0.5).unwrap();
        assert_eq!(out.accepted_draft_count, 0);
        assert_eq!(out.emitted_tokens, vec![1]);
    }
}
