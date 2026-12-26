//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/width_submodel.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: RCR-9 (RUBIKS-CUBE-RUNTIME-PLAN Decision 3): draft-only width
//          sub-model planner for mode B / C (attention head subsets preserving
//          GQA group integrity + FFN shard subsets) and the rule for going back to
//          full width when speculative acceptance drops. It runs no draft itself.
// Inputs:  model attention head counts (`q_heads`, `kv_heads`), FFN shard count,
//          requested width fraction, and observed draft acceptance rate.
// Outputs: `WidthSubmodelPlan` describing active head/shard masks, `DraftOnlyGuard`
//          verdict preventing partial-width outputs from reaching users unverified,
//          and `promote_width_fraction` step recommendation.
// Security Controls:
//   - RCR-9 Decision 3 / CWE-345: partial-width outputs are strictly DRAFT-ONLY;
//     `DraftOnlyGuard::authorize_emit` fails closed unless verified by a full-width
//     pass or promoted to `is_full_width == true`.
//   - CWE-20 / CWE-190 / CWE-400: validates non-zero GQA divisibility, caps head
//     and shard counts (`MAX_ATTENTION_HEADS`, `MAX_TENSOR_SHARDS`), rejects
//     non-finite fractions and rates before any allocation.
// Dependencies: crate::sharding::MAX_TENSOR_SHARDS, serde. No unsafe code, no new crates.
// =============================================================================

use crate::sharding::MAX_TENSOR_SHARDS;
use serde::{Deserialize, Serialize};

/// Upper bound on attention heads validated by the planner (`CWE-400`).
pub const MAX_ATTENTION_HEADS: usize = 512;
/// Minimum acceptance rate required to keep drafting at a reduced width.
pub const DEFAULT_MIN_ACCEPTANCE: f64 = 0.55;
/// Width fraction step added when promoting a sub-model after low acceptance.
pub const DEFAULT_PROMOTE_STEP: f64 = 0.25;

/// Active KV-head / Q-head / FFN-shard subset for a mode B/C draft pass (`RCR-9`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WidthSubmodelPlan {
    pub q_heads_total: usize,
    pub kv_heads_total: usize,
    pub ffn_shards_total: usize,
    /// Active KV-head indices (each retains all `q_heads_total / kv_heads_total` Q heads).
    pub active_kv_heads: Vec<usize>,
    /// Active FFN shard indices in `0..ffn_shards_total`.
    pub active_ffn_shards: Vec<usize>,
    /// Effective active fraction of KV heads (0.0..=1.0).
    pub head_fraction: f64,
    /// Effective active fraction of FFN shards (0.0..=1.0).
    pub ffn_fraction: f64,
    /// True only when every KV head AND every FFN shard is active.
    pub is_full_width: bool,
}

impl WidthSubmodelPlan {
    /// Expands `active_kv_heads` into the corresponding GQA-grouped Q-head indices.
    pub fn active_q_heads(&self) -> Vec<usize> {
        let group = self.q_heads_total / self.kv_heads_total.max(1);
        let mut out = Vec::with_capacity(self.active_kv_heads.len().saturating_mul(group));
        for &kv in &self.active_kv_heads {
            let start = kv.saturating_mul(group);
            for offset in 0..group {
                out.push(start + offset);
            }
        }
        out
    }
}

/// Builds a deterministic, GQA-safe width sub-model plan covering at least one KV head
/// and one FFN shard. Returns `None` on invalid geometry or non-finite fractions (`CWE-20`).
pub fn plan_width_submodel(
    q_heads: usize,
    kv_heads: usize,
    ffn_shards: usize,
    width_fraction: f64,
) -> Option<WidthSubmodelPlan> {
    if q_heads == 0
        || kv_heads == 0
        || q_heads > MAX_ATTENTION_HEADS
        || kv_heads > q_heads
        || !q_heads.is_multiple_of(kv_heads)
        || ffn_shards == 0
        || ffn_shards > MAX_TENSOR_SHARDS
        || !width_fraction.is_finite()
        || width_fraction <= 0.0
        || width_fraction > 1.0
    {
        return None;
    }

    let kv_keep = ((kv_heads as f64) * width_fraction)
        .ceil()
        .clamp(1.0, kv_heads as f64) as usize;
    let ffn_keep = ((ffn_shards as f64) * width_fraction)
        .ceil()
        .clamp(1.0, ffn_shards as f64) as usize;

    let active_kv_heads: Vec<usize> = (0..kv_keep).collect();
    let active_ffn_shards: Vec<usize> = (0..ffn_keep).collect();
    let is_full_width = kv_keep == kv_heads && ffn_keep == ffn_shards;

    Some(WidthSubmodelPlan {
        q_heads_total: q_heads,
        kv_heads_total: kv_heads,
        ffn_shards_total: ffn_shards,
        active_kv_heads,
        active_ffn_shards,
        head_fraction: (kv_keep as f64) / (kv_heads as f64),
        ffn_fraction: (ffn_keep as f64) / (ffn_shards as f64),
        is_full_width,
    })
}

/// Reason a candidate output was allowed or blocked by [`authorize_emit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitVerdict {
    AllowFullWidth,
    AllowVerifiedDraft,
    DenyUnverifiedPartialWidth,
}

/// Enforces `RCR-9` Decision 3: no user-visible output may come from an unverified
/// partial-width pass.
pub fn authorize_emit(plan: &WidthSubmodelPlan, verified_by_full_model: bool) -> EmitVerdict {
    if plan.is_full_width {
        EmitVerdict::AllowFullWidth
    } else if verified_by_full_model {
        EmitVerdict::AllowVerifiedDraft
    } else {
        EmitVerdict::DenyUnverifiedPartialWidth
    }
}

/// Dynamically promotes the draft width fraction upward when observed acceptance drops
/// below `min_acceptance`. Fails closed to `1.0` (full width) on invalid/non-finite inputs.
pub fn promote_width_fraction(
    current_fraction: f64,
    acceptance_rate: f64,
    min_acceptance: f64,
    step: f64,
) -> f64 {
    if !current_fraction.is_finite()
        || !acceptance_rate.is_finite()
        || !min_acceptance.is_finite()
        || !step.is_finite()
        || step <= 0.0
    {
        return 1.0;
    }
    let clamped = current_fraction.clamp(0.0, 1.0);
    if acceptance_rate < min_acceptance {
        (clamped + step).min(1.0)
    } else {
        clamped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_gqa_groups_and_builds_full_width_at_one() {
        let half = plan_width_submodel(16, 4, 8, 0.5).unwrap();
        assert_eq!(half.active_kv_heads, vec![0, 1]);
        assert_eq!(half.active_q_heads(), vec![0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(half.active_ffn_shards, vec![0, 1, 2, 3]);
        assert!(!half.is_full_width);

        let full = plan_width_submodel(16, 4, 8, 1.0).unwrap();
        assert!(full.is_full_width);
        assert_eq!(full.active_q_heads().len(), 16);
        assert_eq!(full.active_ffn_shards.len(), 8);
    }

    #[test]
    fn draft_only_guard_blocks_unverified_partial_width_output() {
        let sub = plan_width_submodel(8, 4, 8, 0.5).unwrap();
        assert_eq!(
            authorize_emit(&sub, false),
            EmitVerdict::DenyUnverifiedPartialWidth
        );
        assert_eq!(authorize_emit(&sub, true), EmitVerdict::AllowVerifiedDraft);
        let full = plan_width_submodel(8, 4, 8, 1.0).unwrap();
        assert_eq!(authorize_emit(&full, false), EmitVerdict::AllowFullWidth);
    }

    #[test]
    fn promotes_on_low_acceptance_and_fails_closed_on_bad_inputs() {
        assert_eq!(
            promote_width_fraction(0.5, 0.4, DEFAULT_MIN_ACCEPTANCE, DEFAULT_PROMOTE_STEP),
            0.75
        );
        assert_eq!(
            promote_width_fraction(0.85, 0.2, DEFAULT_MIN_ACCEPTANCE, DEFAULT_PROMOTE_STEP),
            1.0
        );
        assert_eq!(
            promote_width_fraction(0.5, 0.7, DEFAULT_MIN_ACCEPTANCE, DEFAULT_PROMOTE_STEP),
            0.5
        );
        assert_eq!(promote_width_fraction(0.5, f64::NAN, 0.55, 0.25), 1.0);
        // Invalid geometry rejected.
        assert!(plan_width_submodel(10, 4, 8, 0.5).is_none());
        assert!(plan_width_submodel(8, 4, 0, 0.5).is_none());
        assert!(plan_width_submodel(8, 4, 8, 0.0).is_none());
        assert!(plan_width_submodel(8, 4, 8, 1.2).is_none());
    }
}
