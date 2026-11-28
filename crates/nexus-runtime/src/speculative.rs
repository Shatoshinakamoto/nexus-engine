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
    pub fn record_step(
        &mut self,
        proposed: usize,
        accepted_from_draft: usize,
        emitted_bonus: bool,
    ) {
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

// =============================================================================
// Model-free drafting: Prompt Lookup Decoding (`AG-01`, 2026-11-26)
// =============================================================================
//
// The `N3` verifier above accepts or rejects *proposals*; this section supplies a
// drafter that needs no companion model at all. Prompt Lookup Decoding
// (Saxena, 2023 — `github.com/apoorvumang/prompt-lookup-decoding`, shipped in
// Hugging Face `transformers` and vLLM) proposes tokens by exact n-gram match
// against the context the model already has: take the last `ngram_n` tokens as
// the key, find the most recent earlier occurrence of that key, and propose the
// up-to-`draft_m` tokens that followed it. It is lossless under the same
// verifier (rejected candidates change nothing) and costs only a backward scan
// over token ids — no forward pass, no extra VRAM, no companion download, and
// it works while Offline Mode is on. Its hit rate depends on the task copying
// from its input (code editing, summarisation, RAG, agent tool output); it
// helps little on creative text, which the preview route states plainly.

/// Most tokens an n-gram lookup key may cover.
pub const PROMPT_LOOKUP_MAX_NGRAM_N: usize = 16;
/// Most tokens one draft proposal may carry.
pub const PROMPT_LOOKUP_MAX_DRAFT_M: usize = 64;

/// Validated configuration for the prompt-lookup drafter (`AG-01`).
/// Defaults mirror the reference implementation's `num_pred_token = 10` with a
/// 6-token lookup key, tuned down from llama.cpp's `--spec-ngram-size-n 16`
/// default to favour short confirmed spans on smaller contexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptLookupConfig {
    /// Length of the lookup key (the trailing n-gram searched in the context).
    pub ngram_n: usize,
    /// Longest proposal the drafter may emit from one match.
    pub draft_m: usize,
}

impl Default for PromptLookupConfig {
    fn default() -> Self {
        Self {
            ngram_n: 6,
            draft_m: 10,
        }
    }
}

impl PromptLookupConfig {
    /// Fails closed on out-of-range values (CWE-20): the caller gets a fixed
    /// message instead of a panicking slice index later.
    pub fn validate(&self) -> Result<(), String> {
        if self.ngram_n == 0 || self.ngram_n > PROMPT_LOOKUP_MAX_NGRAM_N {
            return Err(format!(
                "ngram_n must be 1..={PROMPT_LOOKUP_MAX_NGRAM_N}, got {}",
                self.ngram_n
            ));
        }
        if self.draft_m == 0 || self.draft_m > PROMPT_LOOKUP_MAX_DRAFT_M {
            return Err(format!(
                "draft_m must be 1..={PROMPT_LOOKUP_MAX_DRAFT_M}, got {}",
                self.draft_m
            ));
        }
        Ok(())
    }
}

/// Model-free n-gram drafter over the live token context (`AG-01`).
///
/// Deterministic: the *most recent* earlier occurrence of the key wins, so the
/// same context always yields the same proposal. Holds no buffers, so it is
/// cheap to embed in the decode loop or call from the preview route.
#[derive(Debug, Clone, Default)]
pub struct PromptLookupDrafter {
    pub cfg: PromptLookupConfig,
}

impl PromptLookupDrafter {
    pub fn new(cfg: PromptLookupConfig) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self { cfg })
    }

    /// Proposes up to `draft_m` tokens that followed the most recent earlier
    /// occurrence of the trailing `ngram_n`-gram. Empty when the context is too
    /// short or the key never repeats — callers then fall back to plain decode.
    pub fn draft(&self, context: &[u32]) -> Vec<u32> {
        let n = self.cfg.ngram_n;
        let m = self.cfg.draft_m;
        if context.len() <= n {
            return Vec::new();
        }
        let key_start = context.len() - n;
        let key = &context[key_start..];
        // Scan backward for the most recent earlier occurrence (exclusive of the
        // key itself, so `key_start` is never proposed as its own continuation).
        for start in (0..key_start).rev() {
            if &context[start..start + n] == key {
                let end = (start + n + m).min(context.len());
                return context[start + n..end].to_vec();
            }
        }
        Vec::new()
    }
}

/// One replay step of the analytic assisted-generation preview (`AG-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssistedPreviewStep {
    pub proposed: usize,
    pub matched: usize,
    /// First position where the proposal disagreed, when it did.
    pub mismatch_at: Option<usize>,
}

/// Totals of an analytic replay of the prompt-lookup drafter against a
/// reference continuation (`AG-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssistedPreviewTotals {
    pub steps: usize,
    pub proposed: usize,
    pub matched: usize,
    /// `matched / proposed` when any token was proposed, else `None`.
    pub acceptance_ratio: Option<f32>,
}

/// Result of [`replay_prompt_lookup`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssistedPreviewReport {
    pub mode: &'static str,
    pub config: PromptLookupConfig,
    pub totals: AssistedPreviewTotals,
    /// First steps of the replay (capped so a long continuation cannot bloat
    /// the answer; the totals cover every step).
    pub steps: Vec<AssistedPreviewStep>,
    /// Plain statement of what this is and is not (no weights loaded, no
    /// speedup claimed — the acceptance numbers are exact for the supplied
    /// reference continuation only).
    pub note: &'static str,
}

/// Most steps one preview may replay.
pub const ASSISTED_PREVIEW_MAX_STEPS: usize = 256;
/// Most steps returned in the per-step list (totals still cover every step).
pub const ASSISTED_PREVIEW_LISTED_STEPS: usize = 32;

#[allow(unused_assignments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Replays the prompt-lookup drafter against a supplied reference continuation
/// (`AG-02`): at each step the drafter proposes from the context so far, the
/// proposal is compared to the reference, the longest agreeing prefix is
/// "accepted" (exactly what [`verify_greedy_speculative_step`] would do with
/// the target's argmax equal to the reference), and the context advances by the
/// accepted tokens plus the one bonus token greedy verification always emits.
///
/// This is an analytic replay over token ids the caller supplies — no model
/// weights are read and no latency claim is made. It answers "how much of THIS
/// continuation would the drafter have covered", which is the honest question
/// the route can answer without hardware.
pub fn replay_prompt_lookup(
    prompt: &[u32],
    continuation: &[u32],
    cfg: &PromptLookupConfig,
) -> Result<AssistedPreviewReport, String> {
    cfg.validate()?;
    let drafter = PromptLookupDrafter { cfg: cfg.clone() };
    let mut context: Vec<u32> = prompt.to_vec();
    let mut totals = AssistedPreviewTotals {
        steps: 0,
        proposed: 0,
        matched: 0,
        acceptance_ratio: None,
    };
    let mut steps_out: Vec<AssistedPreviewStep> = Vec::new();
    let mut pos = 0usize;
    while pos < continuation.len() && totals.steps < ASSISTED_PREVIEW_MAX_STEPS {
        let proposal = drafter.draft(&context);
        let mut matched = 0usize;
        let mut mismatch_at: Option<usize> = None;
        let mut advanced = 0usize;
        if proposal.is_empty() {
            // No proposal: plain decode advances one reference token.
            context.push(continuation[pos]);
            advanced = 1;
        } else {
            for (i, d) in proposal.iter().enumerate() {
                match continuation.get(pos + i) {
                    // Agreement: the verifier would accept this draft token.
                    Some(r) if r == d => matched += 1,
                    // Mismatch: greedy verification resamples here.
                    Some(_) => {
                        mismatch_at = Some(i);
                        break;
                    }
                    // The reference continuation is exhausted mid-proposal:
                    // the accepted prefix stands, no bonus token exists.
                    None => break,
                }
            }
            // Emitted tokens join the context: every accepted proposal token…
            context.extend_from_slice(&proposal[..matched]);
            if let Some(i) = mismatch_at {
                // …then the token greedy verification resamples at the
                // mismatch position (the reference token there).
                context.push(continuation[pos + i]);
                advanced = matched + 1;
            } else if matched == proposal.len() {
                // Full proposal agreed: greedy verification emits one bonus
                // token, which for this replay is the next reference token.
                if let Some(r) = continuation.get(pos + proposal.len()) {
                    context.push(*r);
                    advanced = matched + 1;
                } else {
                    advanced = matched;
                }
            } else {
                // Exhausted mid-proposal: no bonus token exists.
                advanced = matched;
            }
            let proposed_count = if mismatch_at.is_none() {
                matched
            } else {
                proposal.len()
            };
            totals.proposed += proposed_count;
            totals.matched += matched;
        }
        pos += advanced;
        totals.steps += 1;
        if steps_out.len() < ASSISTED_PREVIEW_LISTED_STEPS {
            let proposed_step = if mismatch_at.is_none() {
                matched
            } else {
                proposal.len()
            };
            steps_out.push(AssistedPreviewStep {
                proposed: proposed_step,
                matched,
                mismatch_at,
            });
        }
    }
    if totals.proposed > 0 {
        totals.acceptance_ratio = Some(totals.matched as f32 / totals.proposed as f32);
    }
    Ok(AssistedPreviewReport {
        mode: "prompt-lookup",
        config: cfg.clone(),
        totals,
        steps: steps_out,
        note: "Analytic replay over the supplied token ids; no model weights are loaded and no speedup is claimed. Acceptance is exact for this reference continuation only.",
    })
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

    #[test]
    fn prompt_lookup_config_fails_closed_out_of_range() {
        assert!(PromptLookupConfig::default().validate().is_ok());
        for bad in [0usize, PROMPT_LOOKUP_MAX_NGRAM_N + 1, 999] {
            let cfg = PromptLookupConfig {
                ngram_n: bad,
                draft_m: 10,
            };
            assert!(cfg.validate().is_err(), "ngram_n={bad} must be refused");
        }
        for bad in [0usize, PROMPT_LOOKUP_MAX_DRAFT_M + 1, 1000] {
            let cfg = PromptLookupConfig {
                ngram_n: 6,
                draft_m: bad,
            };
            assert!(cfg.validate().is_err(), "draft_m={bad} must be refused");
        }
        assert!(PromptLookupDrafter::new(PromptLookupConfig {
            ngram_n: 0,
            draft_m: 4
        })
        .is_err());
        assert!(PromptLookupDrafter::new(PromptLookupConfig::default()).is_ok());
    }

    #[test]
    fn prompt_lookup_drafter_proposes_the_most_recent_match_continuation() {
        // The key (last 3 tokens = [1,2,3]) appears at 0 and 4; the most
        // recent earlier occurrence at 4 is followed by [4,1,2,3] (the tokens
        // at 7..11), so the proposal is that follow-up.
        let drafter = PromptLookupDrafter::new(PromptLookupConfig {
            ngram_n: 3,
            draft_m: 10,
        })
        .unwrap();
        let ctx = [1, 2, 3, 7, 1, 2, 3, 4, 1, 2, 3];
        assert_eq!(drafter.draft(&ctx), vec![4, 1, 2, 3]);

        // A longer follow-up is truncated to draft_m: the occurrence at 4 is
        // followed by [4,5] within the two-token budget.
        let drafter2 = PromptLookupDrafter::new(PromptLookupConfig {
            ngram_n: 3,
            draft_m: 2,
        })
        .unwrap();
        let ctx2 = [1, 2, 3, 7, 1, 2, 3, 4, 5, 1, 2, 3];
        assert_eq!(drafter2.draft(&ctx2), vec![4, 5]);
    }

    #[test]
    fn prompt_lookup_drafter_returns_empty_without_a_repeat_or_short_context() {
        let drafter = PromptLookupDrafter::new(PromptLookupConfig {
            ngram_n: 3,
            draft_m: 4,
        })
        .unwrap();
        assert!(
            drafter.draft(&[1, 2, 3, 4, 5, 6, 7]).is_empty(),
            "no repeated key"
        );
        assert!(
            drafter.draft(&[1, 2]).is_empty(),
            "context shorter than the key"
        );
        assert!(drafter.draft(&[]).is_empty());
    }

    #[test]
    fn replay_prompt_lookup_covers_a_repetitive_reference_end_to_end() {
        // A prompt of two repeats of [1,2,3,4] plus the key again, and a
        // reference continuation that keeps the same period: every proposal
        // should match in full.
        let prompt = vec![1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4];
        let continuation = vec![1, 2, 3, 4, 1, 2, 3, 4];
        let cfg = PromptLookupConfig {
            ngram_n: 4,
            draft_m: 4,
        };
        let r = replay_prompt_lookup(&prompt, &continuation, &cfg).unwrap();
        assert_eq!(r.mode, "prompt-lookup");
        assert!(r.totals.proposed > 0);
        assert_eq!(
            r.totals.matched, r.totals.proposed,
            "perfect period must match fully"
        );
        assert_eq!(r.totals.acceptance_ratio, Some(1.0));
        assert!(!r.steps.is_empty());
        assert!(r.steps.iter().all(|s| s.mismatch_at.is_none()));
    }

    #[test]
    fn replay_prompt_lookup_reports_zero_acceptance_on_unique_text() {
        // No n-gram ever repeats, so nothing is proposed and nothing matches.
        let prompt: Vec<u32> = (0..12).collect();
        let continuation: Vec<u32> = (100..112).collect();
        let cfg = PromptLookupConfig {
            ngram_n: 3,
            draft_m: 4,
        };
        let r = replay_prompt_lookup(&prompt, &continuation, &cfg).unwrap();
        assert_eq!(r.totals.proposed, 0);
        assert_eq!(r.totals.matched, 0);
        assert_eq!(r.totals.acceptance_ratio, None);
        assert_eq!(
            r.totals.steps,
            continuation.len(),
            "plain-decode fallback consumes one token per step"
        );
    }

    #[test]
    fn replay_prompt_lookup_fails_closed_on_bad_config_and_survives_empty_inputs() {
        let cfg = PromptLookupConfig {
            ngram_n: 0,
            draft_m: 4,
        };
        assert!(replay_prompt_lookup(&[1], &[2], &cfg).is_err());
        let ok = PromptLookupConfig::default();
        // Empty continuation: zero steps, no panic.
        let r = replay_prompt_lookup(&[1, 2, 3], &[], &ok).unwrap();
        assert_eq!(r.totals.steps, 0);
        // Empty prompt: nothing to look up, pure fallback steps.
        let r2 = replay_prompt_lookup(&[], &[7, 8, 9], &ok).unwrap();
        assert_eq!(r2.totals.proposed, 0);
        assert_eq!(r2.totals.steps, 3);
    }
}
