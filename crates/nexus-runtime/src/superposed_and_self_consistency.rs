//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/superposed_and_self_consistency.rs
// Purpose: Complementary pure-Rust, bounded planning & voting helpers extending
//          `superposed_drafts.rs` and `sweep_plus.rs` without duplication:
//          - `RTM-13`: request-level superposed k-alternative draft planner
//            combining `superposed_drafts::decide_superposed` width-cost gating
//            with the `FLM-05` 1 GiB free-OS-RAM floor, token budgets, and
//            deterministic per-slot seeds.
//          - `SWP-R7`: standalone k-way self-consistency majority vote with
//            deterministic tie-breaking (votes -> confidence -> shortest length
//            -> lexicographical -> earliest index) and abstain handling.
//          - `SWP-R8`: per-token log-prob confidence-floor stop rule checking
//            mean, minimum single-token, and rolling tail-window confidence.
// Inputs/Outputs: Draft requests, sampled candidate replies, or per-token
//                 log-probs -> deterministic plans, vote outcomes, or stop verdicts.
// Trust Boundaries: Untrusted model replies, confidence vectors, width tables.
// Security Controls:
//   - NIST SP 800-53 SI-10 / OWASP ASVS V5.1 (finite probability/log-prob bounds).
//   - CWE-400 / CWE-190 / CCR-5 (hard caps, saturating arithmetic, zero threads).
//   - CWE-20 (fail closed to sequential / NOT FOUND / withhold on invalid inputs).
// Dependencies: std, `serde`, `thiserror`, existing `square_gate`,
//               `superposed_drafts`, `sweep_exec`, `sweep_plus`.
// =============================================================================

//! Request-level superposed draft planner (`RTM-13`), deterministic k-way
//! self-consistency voting (`SWP-R7`), and per-token log-prob confidence-floor
//! stop rule (`SWP-R8`).

use crate::square_gate::FLM05_MIN_FREE_OS_RAM_BYTES;
use crate::superposed_drafts::{
    best_superposed_k, decide_superposed, SuperposedDecision, DEFAULT_MAX_COST_RATIO,
    MAX_SUPERPOSED_K,
};
use crate::sweep_exec::normalize;
use crate::sweep_plus::MAX_VOTES;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard cap on per-token log-prob slice length (`CWE-400`).
pub const MAX_LOGPROB_TOKENS: usize = 4096;
/// Hard cap on total draft tokens reserved across all superposed slots (`CWE-400`).
pub const MAX_TOTAL_DRAFT_TOKENS: usize = 16_384;
/// Default rolling tail window for late-answer uncertainty detection.
pub const DEFAULT_TAIL_WINDOW: usize = 8;
/// Default minimum mean per-token log-prob (`exp(-0.51) ~= 0.60`).
pub const DEFAULT_MIN_MEAN_LOGPROB: f64 = -0.51;
/// Default minimum single-token log-prob (`exp(-2.30) ~= 0.10`).
pub const DEFAULT_MIN_TOKEN_LOGPROB: f64 = -2.30;
/// Default minimum tail-window mean log-prob (`exp(-0.69) ~= 0.50`).
pub const DEFAULT_MIN_TAIL_LOGPROB: f64 = -0.69;

/// Request for planning `k` superposed alternative drafts (`RTM-13`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuperposedDraftRequest {
    /// Requested alternative count.
    pub requested_k: usize,
    /// Measured `RTM-6` width cost table (`width_cost_us[w]`, index 0 unused).
    pub width_cost_us: Vec<u64>,
    /// Maximum acceptable cost ratio `c(k) / c(1)` (defaults to `DEFAULT_MAX_COST_RATIO`).
    pub max_cost_ratio: Option<f64>,
    /// KV cache bytes required per alternative slot.
    pub kv_bytes_per_alt: u64,
    /// Caller KV cache budget in bytes.
    pub kv_budget_bytes: u64,
    /// Currently free OS RAM in bytes (`FLM-05` floor check).
    pub free_os_ram_bytes: u64,
    /// Max generated tokens per alternative slot.
    pub max_draft_tokens: usize,
    /// Total generated-token cap across all slots.
    pub max_total_draft_tokens: usize,
    /// Deterministic base seed for reproducible slot derivation.
    pub base_seed: u64,
}

/// Planned execution slot for one draft alternative (`RTM-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftSlotPlan {
    pub slot_index: usize,
    pub seed: u64,
    pub max_tokens: usize,
    pub kv_bytes_reserved: u64,
}

/// Square Gate disposition annotation for a superposed draft plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuperposedSquareDisposition {
    /// Parallel superposed drafts stay opt-in switchable when all gates pass.
    OptInParallel,
    /// Failed width, KV, token, or `FLM-05` RAM gate -> sequential fallback.
    SequentialFallback,
}

/// Output plan from [`plan_superposed_drafts`] (`RTM-13`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuperposedDraftPlan {
    pub disposition: SuperposedSquareDisposition,
    pub decision: SuperposedDecision,
    pub recommended_k: usize,
    pub fallback_reason: Option<&'static str>,
    pub slots: Vec<DraftSlotPlan>,
    pub remaining_os_ram_bytes: u64,
    pub total_draft_tokens: usize,
}

fn derive_slot_seed(base: u64, slot: usize) -> u64 {
    // SplitMix64 mixing step for deterministic, uncorrelated per-slot seeds.
    let mut z = base.wrapping_add(
        (slot as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Plans `k` superposed draft slots by composing `superposed_drafts::decide_superposed` with
/// the `FLM-05` 1 GiB free-OS-RAM floor and total token budgets (`RTM-13`).
pub fn plan_superposed_drafts(req: &SuperposedDraftRequest) -> SuperposedDraftPlan {
    let max_ratio = req.max_cost_ratio.unwrap_or(DEFAULT_MAX_COST_RATIO);
    let cap_k = req.requested_k.min(MAX_SUPERPOSED_K);
    let recommended_k = best_superposed_k(
        cap_k,
        &req.width_cost_us,
        max_ratio,
        req.kv_bytes_per_alt,
        req.kv_budget_bytes,
    );
    let base_decision = decide_superposed(
        req.requested_k,
        &req.width_cost_us,
        max_ratio,
        req.kv_bytes_per_alt,
        req.kv_budget_bytes,
    );

    let sequential = |reason: &'static str, decision: SuperposedDecision| {
        let single_tokens = req.max_draft_tokens.min(MAX_TOTAL_DRAFT_TOKENS);
        let slots = (0..req.requested_k.clamp(1, MAX_SUPERPOSED_K))
            .map(|i| DraftSlotPlan {
                slot_index: i,
                seed: derive_slot_seed(req.base_seed, i),
                max_tokens: single_tokens,
                kv_bytes_reserved: req.kv_bytes_per_alt,
            })
            .collect();
        SuperposedDraftPlan {
            disposition: SuperposedSquareDisposition::SequentialFallback,
            decision,
            recommended_k,
            fallback_reason: Some(reason),
            slots,
            remaining_os_ram_bytes: req.free_os_ram_bytes.saturating_sub(req.kv_bytes_per_alt),
            total_draft_tokens: single_tokens
                .saturating_mul(req.requested_k.clamp(1, MAX_SUPERPOSED_K)),
        }
    };

    if req.max_draft_tokens == 0 || req.max_total_draft_tokens == 0 {
        return sequential(
            "zero_token_budget",
            SuperposedDecision::Sequential {
                k: req.requested_k,
                reason: "zero_token_budget",
                estimated_cost_ratio: None,
            },
        );
    }

    match base_decision {
        SuperposedDecision::Parallel {
            k,
            estimated_cost_ratio,
            kv_bytes_reserved,
        } => {
            // Corner 4 (`FLM-05`): reserve KV without crossing the 1 GiB free OS RAM floor.
            let remaining = req.free_os_ram_bytes.saturating_sub(kv_bytes_reserved);
            if remaining < FLM05_MIN_FREE_OS_RAM_BYTES {
                return sequential(
                    "below_flm05_free_ram_floor",
                    SuperposedDecision::Sequential {
                        k,
                        reason: "below_flm05_free_ram_floor",
                        estimated_cost_ratio: Some(estimated_cost_ratio),
                    },
                );
            }
            let total_cap = req.max_total_draft_tokens.min(MAX_TOTAL_DRAFT_TOKENS);
            let total_tokens = req.max_draft_tokens.saturating_mul(k);
            if total_tokens > total_cap {
                return sequential(
                    "exceeds_total_draft_token_budget",
                    SuperposedDecision::Sequential {
                        k,
                        reason: "exceeds_total_draft_token_budget",
                        estimated_cost_ratio: Some(estimated_cost_ratio),
                    },
                );
            }
            let slots = (0..k)
                .map(|i| DraftSlotPlan {
                    slot_index: i,
                    seed: derive_slot_seed(req.base_seed, i),
                    max_tokens: req.max_draft_tokens,
                    kv_bytes_reserved: req.kv_bytes_per_alt,
                })
                .collect();
            SuperposedDraftPlan {
                disposition: SuperposedSquareDisposition::OptInParallel,
                decision: SuperposedDecision::Parallel {
                    k,
                    estimated_cost_ratio,
                    kv_bytes_reserved,
                },
                recommended_k,
                fallback_reason: None,
                slots,
                remaining_os_ram_bytes: remaining,
                total_draft_tokens: total_tokens,
            }
        }
        seq @ SuperposedDecision::Sequential { reason, .. } => sequential(reason, seq),
    }
}

/// Voting rule for [`self_consistency_vote`] (`SWP-R7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VotePolicy {
    /// Winner must hold strictly more than half of all submitted slots (`c * 2 > total`).
    StrictMajority,
    /// Highest-ranked non-abstain answer wins (ties broken deterministically).
    Plurality,
}

/// One sampled answer candidate for self-consistency voting (`SWP-R7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteCandidate {
    /// Raw answer text (normalized internally via `sweep_exec::normalize`).
    pub answer: String,
    /// Optional finite confidence score in `[0.0, 1.0]`.
    pub confidence: Option<f64>,
}

/// Per-normalized-answer tally entry for auditability (`SWP-R7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateTally {
    pub normalized_answer: String,
    pub raw_representative: String,
    pub votes: usize,
    pub mean_confidence: Option<f64>,
    pub first_index: usize,
}

/// Outcome returned by [`self_consistency_vote`] (`SWP-R7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfConsistencyOutcome {
    pub winner: Option<String>,
    pub winner_normalized: Option<String>,
    pub winner_votes: usize,
    pub total_candidates: usize,
    pub abstain_count: usize,
    pub tie_broken: bool,
    pub disagreement_rate: f64,
    pub reason: &'static str,
    pub tallies: Vec<CandidateTally>,
}

/// Validation errors for [`self_consistency_vote`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VoteError {
    #[error("candidate count {0} must be in 1..={MAX_VOTES}")]
    InvalidCandidateCount(usize),
    #[error("candidate confidence must be finite in [0.0, 1.0]")]
    InvalidConfidence,
    #[error("min_confidence must be finite in [0.0, 1.0]")]
    InvalidConfidenceFloor,
}

fn is_abstain(norm: &str) -> bool {
    norm.is_empty() || norm == "not found" || norm == "unknown" || norm == "n a"
}

fn sanitize_raw(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(512)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Runs deterministic k-way self-consistency voting across sampled answers (`SWP-R7`).
///
/// Tie-break order (fully deterministic):
/// 1. higher vote count;
/// 2. higher mean finite confidence (only when both entries have confidence);
/// 3. shorter normalized answer length (anti-bloat Occam rule);
/// 4. lexicographically smaller normalized answer;
/// 5. earliest candidate index.
pub fn self_consistency_vote(
    candidates: &[VoteCandidate],
    policy: VotePolicy,
    min_confidence: Option<f64>,
) -> Result<SelfConsistencyOutcome, VoteError> {
    if candidates.is_empty() || candidates.len() > MAX_VOTES {
        return Err(VoteError::InvalidCandidateCount(candidates.len()));
    }
    if let Some(floor) = min_confidence {
        if !floor.is_finite() || !(0.0..=1.0).contains(&floor) {
            return Err(VoteError::InvalidConfidenceFloor);
        }
    }

    let mut tallies: Vec<(CandidateTally, f64, usize)> = Vec::new();
    let mut abstain_count = 0usize;

    for (idx, cand) in candidates.iter().enumerate() {
        if let Some(c) = cand.confidence {
            if !c.is_finite() || !(0.0..=1.0).contains(&c) {
                return Err(VoteError::InvalidConfidence);
            }
        }
        let clean_raw = sanitize_raw(&cand.answer);
        let norm = normalize(&clean_raw);
        if is_abstain(&norm) {
            abstain_count += 1;
            continue;
        }
        if let Some((entry, conf_sum, conf_n)) = tallies
            .iter_mut()
            .find(|(e, _, _)| e.normalized_answer == norm)
        {
            entry.votes += 1;
            if let Some(c) = cand.confidence {
                *conf_sum += c;
                *conf_n += 1;
            }
        } else {
            let (csum, cn) = match cand.confidence {
                Some(c) => (c, 1usize),
                None => (0.0, 0usize),
            };
            tallies.push((
                CandidateTally {
                    normalized_answer: norm,
                    raw_representative: clean_raw,
                    votes: 1,
                    mean_confidence: cand.confidence,
                    first_index: idx,
                },
                csum,
                cn,
            ));
        }
    }

    let mut finalized: Vec<CandidateTally> = tallies
        .into_iter()
        .map(|(mut entry, csum, cn)| {
            entry.mean_confidence = (cn > 0).then(|| csum / (cn as f64));
            entry
        })
        .collect();

    finalized.sort_by(|a, b| {
        b.votes
            .cmp(&a.votes)
            .then_with(|| match (a.mean_confidence, b.mean_confidence) {
                (Some(ca), Some(cb)) => cb.total_cmp(&ca),
                _ => std::cmp::Ordering::Equal,
            })
            .then_with(|| a.normalized_answer.len().cmp(&b.normalized_answer.len()))
            .then_with(|| a.normalized_answer.cmp(&b.normalized_answer))
            .then_with(|| a.first_index.cmp(&b.first_index))
    });

    let total = candidates.len();
    let Some(best) = finalized.first().cloned() else {
        return Ok(SelfConsistencyOutcome {
            winner: None,
            winner_normalized: None,
            winner_votes: 0,
            total_candidates: total,
            abstain_count,
            tie_broken: false,
            disagreement_rate: 1.0,
            reason: "all_abstained",
            tallies: finalized,
        });
    };

    let tie_broken = finalized
        .get(1)
        .is_some_and(|second| second.votes == best.votes);
    let disagreement_rate = 1.0 - (best.votes as f64) / (total as f64);

    if policy == VotePolicy::StrictMajority && best.votes.saturating_mul(2) <= total {
        return Ok(SelfConsistencyOutcome {
            winner: None,
            winner_normalized: None,
            winner_votes: best.votes,
            total_candidates: total,
            abstain_count,
            tie_broken,
            disagreement_rate,
            reason: "no_strict_majority",
            tallies: finalized,
        });
    }

    if let Some(floor) = min_confidence {
        // SECURITY: fail closed when no finite confidence is present for the winning answer.
        let passes = best.mean_confidence.is_some_and(|c| c >= floor);
        if !passes {
            return Ok(SelfConsistencyOutcome {
                winner: None,
                winner_normalized: None,
                winner_votes: best.votes,
                total_candidates: total,
                abstain_count,
                tie_broken,
                disagreement_rate,
                reason: "below_confidence_floor",
                tallies: finalized,
            });
        }
    }

    Ok(SelfConsistencyOutcome {
        winner: Some(best.raw_representative),
        winner_normalized: Some(best.normalized_answer),
        winner_votes: best.votes,
        total_candidates: total,
        abstain_count,
        tie_broken,
        disagreement_rate,
        reason: if tie_broken {
            "accepted_tie_broken"
        } else {
            "accepted"
        },
        tallies: finalized,
    })
}

/// Threshold policy for the per-token log-prob stop rule (`SWP-R8`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogProbStopPolicy {
    /// Minimum mean per-token log-probability (e.g. `-0.51` ~= `0.60`).
    pub min_mean_logprob: f64,
    /// Minimum allowed single-token log-probability (e.g. `-2.30` ~= `0.10`).
    pub min_token_logprob: f64,
    /// Minimum mean log-probability over the final `tail_window` tokens.
    pub min_tail_logprob: f64,
    /// Number of trailing tokens checked for end-of-answer uncertainty collapse.
    pub tail_window: usize,
}

impl Default for LogProbStopPolicy {
    fn default() -> Self {
        Self {
            min_mean_logprob: DEFAULT_MIN_MEAN_LOGPROB,
            min_token_logprob: DEFAULT_MIN_TOKEN_LOGPROB,
            min_tail_logprob: DEFAULT_MIN_TAIL_LOGPROB,
            tail_window: DEFAULT_TAIL_WINDOW,
        }
    }
}

/// Stop decision emitted by [`evaluate_token_logprob_stop`] (`SWP-R8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceStopAction {
    Accept,
    WithholdLowMean,
    WithholdLowMinToken,
    WithholdLowTail,
    FailClosedInvalidInput,
}

/// Diagnostic verdict from [`evaluate_token_logprob_stop`] (`SWP-R8`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogProbStopVerdict {
    pub action: ConfidenceStopAction,
    pub accepted: bool,
    pub token_count: usize,
    pub mean_logprob: f64,
    pub min_logprob: f64,
    pub tail_mean_logprob: f64,
    pub geom_mean_prob: f64,
    pub min_token_prob: f64,
    pub tail_mean_prob: f64,
}

/// Evaluates per-token log-probabilities against mean, minimum, and tail confidence floors (`SWP-R8`).
pub fn evaluate_token_logprob_stop(
    logprobs: &[f64],
    policy: &LogProbStopPolicy,
) -> LogProbStopVerdict {
    let invalid = LogProbStopVerdict {
        action: ConfidenceStopAction::FailClosedInvalidInput,
        accepted: false,
        token_count: logprobs.len(),
        mean_logprob: f64::NAN,
        min_logprob: f64::NAN,
        tail_mean_logprob: f64::NAN,
        geom_mean_prob: 0.0,
        min_token_prob: 0.0,
        tail_mean_prob: 0.0,
    };

    if logprobs.is_empty()
        || logprobs.len() > MAX_LOGPROB_TOKENS
        || policy.tail_window == 0
        || !policy.min_mean_logprob.is_finite()
        || !policy.min_token_logprob.is_finite()
        || !policy.min_tail_logprob.is_finite()
        || policy.min_mean_logprob > 0.0
        || policy.min_token_logprob > 0.0
        || policy.min_tail_logprob > 0.0
    {
        return invalid;
    }

    let mut sum = 0.0f64;
    let mut min_lp = 0.0f64;
    let tail_len = policy.tail_window.min(logprobs.len());
    let tail_start = logprobs.len() - tail_len;
    let mut tail_sum = 0.0f64;

    for (i, &raw_lp) in logprobs.iter().enumerate() {
        // SECURITY: reject NaN/Inf and clearly positive invalid log-probabilities (`SI-10`).
        if !raw_lp.is_finite() || raw_lp > 1e-6 {
            return invalid;
        }
        let lp = raw_lp.min(0.0);
        sum += lp;
        if lp < min_lp {
            min_lp = lp;
        }
        if i >= tail_start {
            tail_sum += lp;
        }
    }

    let n = logprobs.len() as f64;
    let mean_logprob = sum / n;
    let tail_mean_logprob = tail_sum / (tail_len as f64);

    let action = if mean_logprob < policy.min_mean_logprob {
        ConfidenceStopAction::WithholdLowMean
    } else if min_lp < policy.min_token_logprob {
        ConfidenceStopAction::WithholdLowMinToken
    } else if tail_mean_logprob < policy.min_tail_logprob {
        ConfidenceStopAction::WithholdLowTail
    } else {
        ConfidenceStopAction::Accept
    };

    LogProbStopVerdict {
        action,
        accepted: action == ConfidenceStopAction::Accept,
        token_count: logprobs.len(),
        mean_logprob,
        min_logprob: min_lp,
        tail_mean_logprob,
        geom_mean_prob: mean_logprob.exp(),
        min_token_prob: min_lp.exp(),
        tail_mean_prob: tail_mean_logprob.exp(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superposed_draft_planner_enforces_width_ram_and_token_gates() {
        let ok = plan_superposed_drafts(&SuperposedDraftRequest {
            requested_k: 3,
            width_cost_us: vec![0, 1000, 1150, 1400, 1900],
            max_cost_ratio: None,
            kv_bytes_per_alt: 1024 * 1024,
            kv_budget_bytes: 16 * 1024 * 1024,
            free_os_ram_bytes: 2 * 1024 * 1024 * 1024,
            max_draft_tokens: 64,
            max_total_draft_tokens: 512,
            base_seed: 42,
        });
        assert_eq!(ok.disposition, SuperposedSquareDisposition::OptInParallel);
        assert_eq!(ok.slots.len(), 3);
        assert_ne!(ok.slots[0].seed, ok.slots[1].seed);
        assert_eq!(ok.total_draft_tokens, 192);

        // FLM-05 free RAM floor triggers sequential fallback.
        let low_ram = plan_superposed_drafts(&SuperposedDraftRequest {
            requested_k: 3,
            width_cost_us: vec![0, 1000, 1150, 1400],
            max_cost_ratio: None,
            kv_bytes_per_alt: 16 * 1024 * 1024,
            kv_budget_bytes: 64 * 1024 * 1024,
            free_os_ram_bytes: FLM05_MIN_FREE_OS_RAM_BYTES,
            max_draft_tokens: 64,
            max_total_draft_tokens: 512,
            base_seed: 42,
        });
        assert_eq!(
            low_ram.disposition,
            SuperposedSquareDisposition::SequentialFallback
        );
        assert_eq!(low_ram.fallback_reason, Some("below_flm05_free_ram_floor"));
    }

    #[test]
    fn self_consistency_vote_is_deterministic_and_fail_closed() {
        // Strict majority rejects a 2-2 tie.
        let tied = vec![
            VoteCandidate {
                answer: "Alpha".into(),
                confidence: Some(0.8),
            },
            VoteCandidate {
                answer: "Beta".into(),
                confidence: Some(0.9),
            },
            VoteCandidate {
                answer: "alpha".into(),
                confidence: Some(0.8),
            },
            VoteCandidate {
                answer: "BETA!".into(),
                confidence: Some(0.9),
            },
        ];
        let strict = self_consistency_vote(&tied, VotePolicy::StrictMajority, None).unwrap();
        assert_eq!(strict.winner, None);
        assert_eq!(strict.reason, "no_strict_majority");
        assert!(strict.tie_broken);

        // Plurality breaks the 2-2 tie deterministically by higher mean confidence ("Beta").
        let plur = self_consistency_vote(&tied, VotePolicy::Plurality, Some(0.85)).unwrap();
        assert_eq!(plur.winner_normalized.as_deref(), Some("beta"));
        assert_eq!(plur.reason, "accepted_tie_broken");

        // Missing confidence fails closed when a floor is set.
        let no_conf = vec![VoteCandidate {
            answer: "Gamma".into(),
            confidence: None,
        }];
        let gated = self_consistency_vote(&no_conf, VotePolicy::StrictMajority, Some(0.5)).unwrap();
        assert_eq!(gated.winner, None);
        assert_eq!(gated.reason, "below_confidence_floor");
    }

    #[test]
    fn token_logprob_stop_catches_tail_collapse_and_invalid_values() {
        let policy = LogProbStopPolicy::default();
        let good = evaluate_token_logprob_stop(&[-0.1, -0.2, -0.15, -0.05], &policy);
        assert!(good.accepted);
        assert_eq!(good.action, ConfidenceStopAction::Accept);

        // High overall mean, sharp uncertainty drop at the tail.
        let mut tail_drop = vec![-0.02; 24];
        tail_drop.extend([-1.1; 8]);
        let td = evaluate_token_logprob_stop(&tail_drop, &policy);
        assert!(!td.accepted);
        assert_eq!(td.action, ConfidenceStopAction::WithholdLowTail);

        // Single huge spike triggers min-token check even when mean stays healthy.
        let mut spike = vec![-0.05; 16];
        spike[4] = -3.0;
        let sp = evaluate_token_logprob_stop(&spike, &policy);
        assert!(!sp.accepted);
        assert_eq!(sp.action, ConfidenceStopAction::WithholdLowMinToken);

        // Positive log-prob fails closed.
        let bad = evaluate_token_logprob_stop(&[-0.1, 0.5], &policy);
        assert!(!bad.accepted);
        assert_eq!(bad.action, ConfidenceStopAction::FailClosedInvalidInput);
    }
}
