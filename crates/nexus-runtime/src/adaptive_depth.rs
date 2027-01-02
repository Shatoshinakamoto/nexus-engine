// =============================================================================
// File: crates/nexus-runtime/src/adaptive_depth.rs
// Purpose: Adaptive inference depth & MoE prefetch helpers:
//          - `SWP-W1`: CALM-style calibrated early-exit confidence gate.
//          - `SWP-W2`: LayerSkip early-exit self-speculative prefix verifier.
//          - `SWP-W3`: Mixture-of-Depths top-k token capacity selector.
//          - `SWP-W5`: Next-layer MoE expert prefetch pre-gating planner.
// Inputs / trust boundaries: Probabilities, logits, draft/target token IDs, and
//          memory budgets are validated before making routing decisions.
// Security controls:
//   - CWE-20 (input validation): rejects NaN/inf, out-of-range ratios, and zero
//     layer counts fail-closed (no unsafe early exit on corrupt scores).
//   - CWE-400 (resource bounds): `moe_prefetch_plan` never exceeds
//     `ram_budget_bytes` using checked/saturating arithmetic.
//   - NIST SP 800-53 SC-5 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `std`, `thiserror` (workspace pins only).
// =============================================================================

//! Adaptive-depth gates (`SWP-W1/W2/W3`) and RAM-bounded MoE expert prefetch (`SWP-W5`).

use thiserror::Error;

/// Errors returned by adaptive-depth helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AdaptiveDepthError {
    #[error("empty input slice")]
    EmptyInput,
    #[error("invalid probability, margin, or capacity ratio")]
    InvalidThreshold,
    #[error("invalid layer index or count")]
    InvalidLayer,
    #[error("invalid memory budget or expert size")]
    InvalidBudget,
}

/// Evaluates whether a decoder layer may exit early under CALM calibrated confidence (`SWP-W1`).
/// Refuses exit before `min_layer_floor` or on any non-finite/out-of-range confidence signal.
pub fn calm_should_exit(
    top1_prob: f32,
    top2_margin: f32,
    prob_threshold: f32,
    margin_threshold: f32,
    layer_idx: usize,
    total_layers: usize,
    min_layer_floor: usize,
) -> Result<bool, AdaptiveDepthError> {
    // SECURITY: fail closed on NaN/inf or invalid layer/threshold bounds (CWE-20).
    if total_layers == 0 || layer_idx >= total_layers {
        return Err(AdaptiveDepthError::InvalidLayer);
    }
    if !top1_prob.is_finite()
        || !top2_margin.is_finite()
        || !prob_threshold.is_finite()
        || !margin_threshold.is_finite()
        || !(0.0..=1.0).contains(&top1_prob)
        || !(0.0..=1.0).contains(&top2_margin)
        || !(0.0..=1.0).contains(&prob_threshold)
        || !(0.0..=1.0).contains(&margin_threshold)
    {
        return Err(AdaptiveDepthError::InvalidThreshold);
    }
    if layer_idx + 1 < min_layer_floor || layer_idx + 1 == total_layers {
        return Ok(false);
    }
    Ok(top1_prob >= prob_threshold && top2_margin >= margin_threshold)
}

/// Result of verifying early-exit draft tokens against full-depth target tokens (`SWP-W2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerSkipCheck {
    pub accepted_prefix: usize,
    pub first_mismatch: Option<usize>,
    pub all_matched: bool,
}

/// Verifies draft token prefix greedily against target tokens (`SWP-W2`).
#[must_use]
pub fn layerskip_verify(draft_tokens: &[u32], target_tokens: &[u32]) -> LayerSkipCheck {
    let common = draft_tokens.len().min(target_tokens.len());
    let mut accepted = 0;
    while accepted < common && draft_tokens[accepted] == target_tokens[accepted] {
        accepted += 1;
    }
    let all_matched = accepted == draft_tokens.len() && draft_tokens.len() <= target_tokens.len();
    LayerSkipCheck {
        accepted_prefix: accepted,
        first_mismatch: (!all_matched && accepted < common).then_some(accepted),
        all_matched,
    }
}

/// Selects the top `ceil(len * capacity_ratio)` tokens for Mixture-of-Depths full compute (`SWP-W3`).
/// Returns a boolean mask aligned with `router_scores` (deterministic tie-break by token index).
pub fn mod_select_tokens(
    router_scores: &[f32],
    capacity_ratio: f32,
) -> Result<Vec<bool>, AdaptiveDepthError> {
    if router_scores.is_empty() {
        return Err(AdaptiveDepthError::EmptyInput);
    }
    if !capacity_ratio.is_finite() || capacity_ratio <= 0.0 || capacity_ratio > 1.0 {
        return Err(AdaptiveDepthError::InvalidThreshold);
    }
    if router_scores.iter().any(|s| !s.is_finite()) {
        return Err(AdaptiveDepthError::InvalidThreshold);
    }
    let keep = ((router_scores.len() as f32) * capacity_ratio).ceil() as usize;
    let keep = keep.clamp(1, router_scores.len());
    let mut order: Vec<(usize, f32)> = router_scores.iter().copied().enumerate().collect();
    order.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut mask = vec![false; router_scores.len()];
    for (idx, _) in order.into_iter().take(keep) {
        mask[idx] = true;
    }
    Ok(mask)
}

/// Plans bounded next-layer MoE expert prefetches strictly within `ram_budget_bytes` (`SWP-W5`).
/// Returns sorted-by-priority expert indices fitting inside the RAM budget.
pub fn moe_prefetch_plan(
    prev_expert_logits: &[f32],
    top_k: usize,
    ram_budget_bytes: u64,
    bytes_per_expert: u64,
) -> Result<Vec<usize>, AdaptiveDepthError> {
    if prev_expert_logits.is_empty() {
        return Err(AdaptiveDepthError::EmptyInput);
    }
    if prev_expert_logits.iter().any(|v| !v.is_finite()) {
        return Err(AdaptiveDepthError::InvalidThreshold);
    }
    if bytes_per_expert == 0 {
        return Err(AdaptiveDepthError::InvalidBudget);
    }
    // SECURITY: cap prefetch count strictly to what fits within ram_budget_bytes (CWE-400).
    let max_fit = usize::try_from(ram_budget_bytes / bytes_per_expert).unwrap_or(usize::MAX);
    let want = top_k.min(max_fit).min(prev_expert_logits.len());
    if want == 0 {
        return Ok(Vec::new());
    }
    let mut order: Vec<(usize, f32)> = prev_expert_logits.iter().copied().enumerate().collect();
    order.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(order.into_iter().take(want).map(|(i, _)| i).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calm_gate_enforces_floor_and_rejects_nan() {
        assert_eq!(
            calm_should_exit(0.95, 0.70, 0.90, 0.50, 2, 32, 6),
            Ok(false)
        );
        assert_eq!(calm_should_exit(0.95, 0.70, 0.90, 0.50, 8, 32, 6), Ok(true));
        assert_eq!(
            calm_should_exit(0.95, 0.70, 0.90, 0.50, 31, 32, 6),
            Ok(false)
        );
        assert_eq!(
            calm_should_exit(f32::NAN, 0.70, 0.90, 0.50, 8, 32, 6),
            Err(AdaptiveDepthError::InvalidThreshold)
        );
    }

    #[test]
    fn layerskip_mod_and_moe_prefetch_work_deterministically() {
        let chk = layerskip_verify(&[10, 20, 30, 40], &[10, 20, 99, 40]);
        assert_eq!(chk.accepted_prefix, 2);
        assert_eq!(chk.first_mismatch, Some(2));
        assert!(!chk.all_matched);

        let full = layerskip_verify(&[10, 20], &[10, 20, 30]);
        assert!(full.all_matched);
        assert_eq!(full.accepted_prefix, 2);

        let mask = mod_select_tokens(&[0.1, 0.9, 0.4, 0.9], 0.5).unwrap();
        assert_eq!(mask, vec![false, true, false, true]);
        assert_eq!(
            mod_select_tokens(&[0.1], 0.0),
            Err(AdaptiveDepthError::InvalidThreshold)
        );

        let pf = moe_prefetch_plan(&[0.2, 3.5, 1.1, 2.8], 4, 250, 100).unwrap();
        assert_eq!(pf, vec![1, 3]);
    }
}
