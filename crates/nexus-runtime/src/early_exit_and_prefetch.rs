//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/early_exit_and_prefetch.rs
// Purpose: Pure-Rust, bounded adaptive-depth and MoE prefetch planning layer
//          extending `adaptive_depth.rs` and `os_ram_probe.rs` without touching
//          default decode loops:
//            - `SWP-W1`: temperature-calibrated CALM softmax + sample-floor
//              early-exit gate and per-session exit telemetry tracker.
//            - `SWP-W2`: LayerSkip self-speculative verify contract enforcing
//              model-support attestation, draft-length bounds, and rollback info.
//            - `SWP-W3`: Mixture-of-Depths token-routing planner with a hard
//              compute token cap and protected sink/BOS positions.
//            - `SWP-W5`: pre-gating next-layer MoE expert prefetch planner
//              strictly enforcing the `FLM-05` `1 GiB` free OS RAM floor
//              (`MIN_FREE_OS_RAM_MIB_FLOOR`) and opt-in disabled-by-default flag.
// Inputs / Trust Boundaries:
//   Logits, draft/target token slices, router scores, and OS memory snapshots
//   are untrusted inputs checked fail-closed before routing or prefetching.
// Security Controls:
//   - CWE-20 (input validation): rejects NaN/inf, zero/negative temperature,
//     oversized draft batches, and invalid layer indices.
//   - CWE-400 / CCR-1 / CCR-5: hard `max_routed_tokens` cap and strict `1 GiB`
//     free OS RAM floor before planning any speculative expert prefetch.
// Dependencies: `std`, `serde`, `thiserror`, `adaptive_depth`, `os_ram_probe`.
// =============================================================================

//! Calibrated CALM early-exit (`SWP-W1`), LayerSkip self-speculative verify
//! contract (`SWP-W2`), budget-capped MoD routing (`SWP-W3`), and `FLM-05`
//! `1 GiB`-floor MoE expert prefetch planner (`SWP-W5`).

use crate::adaptive_depth::{
    calm_should_exit, layerskip_verify, mod_select_tokens, moe_prefetch_plan, AdaptiveDepthError,
};
use crate::engine::MAX_EARLY_EXIT_DRAFT;
use crate::os_ram_probe::{OsMemorySnapshot, MIN_FREE_OS_RAM_MIB_FLOOR};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact `FLM-05` minimum free physical OS RAM floor in bytes (1 GiB).
pub const FLM05_MIN_FREE_RAM_BYTES: u64 = MIN_FREE_OS_RAM_MIB_FLOOR * 1024 * 1024;
/// Maximum logits accepted by the calibrated softmax helper (`CWE-400`).
pub const MAX_CALM_VOCAB_SLICE: usize = 262_144;
/// Maximum sink/BOS positions exempted from MoD skipping (`CWE-400`).
pub const MAX_MOD_ALWAYS_ROUTE: usize = 32;
/// Maximum prefetch precision samples retained in [`PrefetchHitTracker`] (`CWE-400`).
pub const MAX_PREFETCH_HISTORY: usize = 256;

/// Errors returned by calibrated early-exit, LayerSkip, MoD, and prefetch planners.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EarlyExitError {
    #[error(transparent)]
    Core(#[from] AdaptiveDepthError),
    #[error("invalid calibration profile: {0}")]
    InvalidCalibration(&'static str),
    #[error("logits slice exceeds maximum allowed size")]
    LogitsTooLarge,
    #[error("draft batch invalid: {0}")]
    InvalidDraftBatch(&'static str),
    #[error("invalid MoD budget configuration: {0}")]
    InvalidModBudget(&'static str),
    #[error("invalid prefetch configuration: {0}")]
    InvalidPrefetchConfig(&'static str),
}

// =============================================================================
// SWP-W1: Calibrated CALM early-exit gate
// =============================================================================

/// Temperature-calibrated confidence parameters for CALM early exit (`SWP-W1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalmCalibrationProfile {
    /// Positive temperature divisor fitted on held-out calibration prompts.
    pub temperature: f32,
    /// Minimum top-1 softmax probability required to exit.
    pub prob_threshold: f32,
    /// Minimum `top1 - top2` probability margin required to exit.
    pub margin_threshold: f32,
    /// Lowest 1-based layer depth eligible for early exit.
    pub min_layer_floor: usize,
    /// Number of held-out calibration samples backing this profile.
    pub calibration_samples: usize,
    /// Minimum sample count required before exiting is permitted.
    pub min_calibration_samples: usize,
}

impl Default for CalmCalibrationProfile {
    fn default() -> Self {
        Self {
            temperature: 1.0,
            prob_threshold: 0.92,
            margin_threshold: 0.65,
            min_layer_floor: 6,
            calibration_samples: 0,
            min_calibration_samples: 64,
        }
    }
}

/// Decision returned by [`calm_calibrate_and_gate`] (`SWP-W1`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CalmGateDecision {
    pub should_exit: bool,
    pub calibrated_top1_prob: f32,
    pub calibrated_top2_margin: f32,
    pub entropy_nats: f32,
    pub uncalibrated_fallback: bool,
}

/// Applies numerically stable temperature-scaled softmax to `logits` and runs
/// [`crate::adaptive_depth::calm_should_exit`] (`SWP-W1`), failing closed when uncalibrated.
pub fn calm_calibrate_and_gate(
    logits: &[f32],
    profile: &CalmCalibrationProfile,
    layer_idx: usize,
    total_layers: usize,
) -> Result<CalmGateDecision, EarlyExitError> {
    if logits.is_empty() {
        return Err(AdaptiveDepthError::EmptyInput.into());
    }
    if logits.len() > MAX_CALM_VOCAB_SLICE {
        return Err(EarlyExitError::LogitsTooLarge);
    }
    if !profile.temperature.is_finite() || profile.temperature <= 0.0 {
        return Err(EarlyExitError::InvalidCalibration(
            "temperature must be finite and > 0",
        ));
    }
    if logits.iter().any(|v| !v.is_finite()) {
        return Err(AdaptiveDepthError::InvalidThreshold.into());
    }

    let inv_t = 1.0f64 / f64::from(profile.temperature);
    let mut max_scaled = f64::NEG_INFINITY;
    for &x in logits {
        let s = f64::from(x) * inv_t;
        if s > max_scaled {
            max_scaled = s;
        }
    }
    let mut sum_exp = 0.0f64;
    for &x in logits {
        sum_exp += ((f64::from(x) * inv_t) - max_scaled).exp();
    }
    if !sum_exp.is_finite() || sum_exp <= 0.0 {
        return Err(AdaptiveDepthError::InvalidThreshold.into());
    }

    let mut top1 = 0.0f64;
    let mut top2 = 0.0f64;
    let mut entropy = 0.0f64;
    for &x in logits {
        let p = ((f64::from(x) * inv_t) - max_scaled).exp() / sum_exp;
        if p > top1 {
            top2 = top1;
            top1 = p;
        } else if p > top2 {
            top2 = p;
        }
        if p > 0.0 {
            entropy -= p * p.ln();
        }
    }
    let top1_f = (top1 as f32).clamp(0.0, 1.0);
    let margin_f = ((top1 - top2).max(0.0) as f32).clamp(0.0, 1.0);

    // Fail closed if profile lacks minimum calibration samples.
    if profile.calibration_samples < profile.min_calibration_samples {
        let _ = calm_should_exit(
            top1_f,
            margin_f,
            profile.prob_threshold,
            profile.margin_threshold,
            layer_idx,
            total_layers,
            profile.min_layer_floor,
        )?;
        return Ok(CalmGateDecision {
            should_exit: false,
            calibrated_top1_prob: top1_f,
            calibrated_top2_margin: margin_f,
            entropy_nats: entropy as f32,
            uncalibrated_fallback: true,
        });
    }

    let should_exit = calm_should_exit(
        top1_f,
        margin_f,
        profile.prob_threshold,
        profile.margin_threshold,
        layer_idx,
        total_layers,
        profile.min_layer_floor,
    )?;
    Ok(CalmGateDecision {
        should_exit,
        calibrated_top1_prob: top1_f,
        calibrated_top2_margin: margin_f,
        entropy_nats: entropy as f32,
        uncalibrated_fallback: false,
    })
}

/// Bounded session accumulator tracking CALM exit rates honestly (`SWP-W1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalmExitTracker {
    pub tokens_evaluated: u64,
    pub early_exits: u64,
    pub layers_executed: u64,
    pub full_layers_possible: u64,
}

impl CalmExitTracker {
    /// Records one decoded token's executed layer count versus total depth.
    pub fn record(&mut self, executed_layers: usize, total_layers: usize, exited_early: bool) {
        self.tokens_evaluated = self.tokens_evaluated.saturating_add(1);
        if exited_early {
            self.early_exits = self.early_exits.saturating_add(1);
        }
        self.layers_executed = self.layers_executed.saturating_add(executed_layers as u64);
        self.full_layers_possible = self
            .full_layers_possible
            .saturating_add(total_layers as u64);
    }

    /// Fraction of full depth actually executed (`1.0` when empty or zero exits).
    #[must_use]
    pub fn effective_depth_ratio(&self) -> f64 {
        if self.full_layers_possible == 0 {
            return 1.0;
        }
        (self.layers_executed as f64) / (self.full_layers_possible as f64)
    }
}

// =============================================================================
// SWP-W2: LayerSkip self-speculative verify contract
// =============================================================================

/// Contract describing a LayerSkip early-exit draft batch (`SWP-W2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerSkipDraftBatch {
    pub draft_layer_idx: usize,
    pub full_layers: usize,
    pub draft_tokens: Vec<u32>,
    pub max_draft_len: usize,
    /// Must be `true` only for checkpoints explicitly trained with LayerSkip.
    pub model_supports_layerskip: bool,
}

/// Result of verifying a [`LayerSkipDraftBatch`] against full-depth target tokens (`SWP-W2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayerSkipVerifyContract {
    pub accepted_prefix: usize,
    pub first_mismatch: Option<usize>,
    pub bonus_token: Option<u32>,
    pub rollback_offset: usize,
    pub all_matched: bool,
    pub accept_rate: f64,
}

/// Verifies a self-speculative LayerSkip draft batch using `adaptive_depth::layerskip_verify`.
pub fn verify_layerskip_batch(
    batch: &LayerSkipDraftBatch,
    target_tokens: &[u32],
) -> Result<LayerSkipVerifyContract, EarlyExitError> {
    if !batch.model_supports_layerskip {
        return Err(EarlyExitError::InvalidDraftBatch(
            "checkpoint does not declare LayerSkip training support",
        ));
    }
    if batch.full_layers == 0 || batch.draft_layer_idx >= batch.full_layers {
        return Err(EarlyExitError::InvalidDraftBatch(
            "draft_layer_idx must be < full_layers",
        ));
    }
    if batch.max_draft_len == 0 || batch.max_draft_len > MAX_EARLY_EXIT_DRAFT {
        return Err(EarlyExitError::InvalidDraftBatch(
            "max_draft_len outside 1..=MAX_EARLY_EXIT_DRAFT",
        ));
    }
    if batch.draft_tokens.is_empty() || batch.draft_tokens.len() > batch.max_draft_len {
        return Err(EarlyExitError::InvalidDraftBatch(
            "draft_tokens length outside 1..=max_draft_len",
        ));
    }
    if target_tokens.is_empty() {
        return Err(EarlyExitError::InvalidDraftBatch("empty target_tokens"));
    }

    let chk = layerskip_verify(&batch.draft_tokens, target_tokens);
    let bonus_token = (chk.all_matched && target_tokens.len() > batch.draft_tokens.len())
        .then(|| target_tokens[batch.draft_tokens.len()]);
    let rollback_offset = chk.accepted_prefix;
    let accept_rate = (chk.accepted_prefix as f64) / (batch.draft_tokens.len() as f64);

    Ok(LayerSkipVerifyContract {
        accepted_prefix: chk.accepted_prefix,
        first_mismatch: chk.first_mismatch,
        bonus_token,
        rollback_offset,
        all_matched: chk.all_matched,
        accept_rate,
    })
}

// =============================================================================
// SWP-W3: Mixture-of-Depths token-routing budget cap
// =============================================================================

/// Compute-budget policy for Mixture-of-Depths token routing (`SWP-W3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModBudgetConfig {
    pub capacity_ratio: f32,
    pub max_routed_tokens: usize,
    /// Sink/BOS positions forced into the routed set before scoring remaining tokens.
    pub always_route_positions: Vec<usize>,
}

/// Deterministic routing plan returned by [`plan_mod_routing_with_budget`] (`SWP-W3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModRoutingPlan {
    pub mask: Vec<bool>,
    pub routed_indices: Vec<usize>,
    pub skipped_indices: Vec<usize>,
    pub compute_fraction: f64,
}

/// Computes a bounded MoD routing plan never exceeding `config.max_routed_tokens` (`CWE-400`).
pub fn plan_mod_routing_with_budget(
    router_scores: &[f32],
    config: &ModBudgetConfig,
) -> Result<ModRoutingPlan, EarlyExitError> {
    if config.max_routed_tokens == 0 {
        return Err(EarlyExitError::InvalidModBudget(
            "max_routed_tokens must be >= 1",
        ));
    }
    if config.always_route_positions.len() > MAX_MOD_ALWAYS_ROUTE {
        return Err(EarlyExitError::InvalidModBudget(
            "always_route_positions exceeds cap",
        ));
    }
    // Delegate base validation and ratio computation to `adaptive_depth::mod_select_tokens`.
    let base_mask = mod_select_tokens(router_scores, config.capacity_ratio)?;
    let n = router_scores.len();
    let ratio_keep = base_mask.iter().filter(|&&b| b).count();
    let target_keep = ratio_keep.min(config.max_routed_tokens).min(n);

    let mut mask = vec![false; n];
    let mut selected = 0usize;
    for &pos in &config.always_route_positions {
        if pos >= n {
            return Err(EarlyExitError::InvalidModBudget(
                "always_route_positions index out of bounds",
            ));
        }
        if !mask[pos] && selected < target_keep {
            mask[pos] = true;
            selected += 1;
        }
    }

    if selected < target_keep {
        let mut remaining: Vec<(usize, f32)> = router_scores
            .iter()
            .copied()
            .enumerate()
            .filter(|(i, _)| !mask[*i])
            .collect();
        remaining.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (idx, _) in remaining.into_iter().take(target_keep - selected) {
            mask[idx] = true;
        }
    }

    let mut routed_indices = Vec::new();
    let mut skipped_indices = Vec::new();
    for (idx, &keep) in mask.iter().enumerate() {
        if keep {
            routed_indices.push(idx);
        } else {
            skipped_indices.push(idx);
        }
    }
    let compute_fraction = (routed_indices.len() as f64) / (n as f64);
    Ok(ModRoutingPlan {
        mask,
        routed_indices,
        skipped_indices,
        compute_fraction,
    })
}

// =============================================================================
// SWP-W5: Pre-gating next-layer MoE expert prefetch planner (`FLM-05` 1 GiB floor)
// =============================================================================

/// Reason a prefetch plan returned zero experts (`SWP-W5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefetchSkipReason {
    DisabledByDefault,
    LastLayer,
    BelowRamFloor,
    InsufficientBudget,
}

/// Configuration for next-layer MoE expert prefetching (`SWP-W5`, disabled until A/B proven).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchPlannerConfig {
    pub enabled: bool,
    pub top_k: usize,
    pub bytes_per_expert: u64,
    pub explicit_ram_budget_bytes: u64,
    /// Hard minimum free physical OS RAM retained (defaults to `FLM-05` 1 GiB).
    pub min_free_ram_floor_bytes: u64,
    /// Extra safety reserve above the 1 GiB floor (`CCR-1`).
    pub headroom_reserve_bytes: u64,
}

impl Default for PrefetchPlannerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            top_k: 2,
            bytes_per_expert: 64 * 1024 * 1024,
            explicit_ram_budget_bytes: 512 * 1024 * 1024,
            min_free_ram_floor_bytes: FLM05_MIN_FREE_RAM_BYTES,
            headroom_reserve_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Output of [`plan_next_layer_prefetch`] (`SWP-W5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchPlan {
    pub target_layer_idx: Option<usize>,
    pub experts: Vec<usize>,
    pub reserved_bytes: u64,
    pub effective_budget_bytes: u64,
    pub skip_reason: Option<PrefetchSkipReason>,
}

/// Plans bounded next-layer MoE expert prefetches while strictly honoring the
/// `FLM-05` `1 GiB` OS free physical RAM floor (`CCR-1` / `CCR-5`).
pub fn plan_next_layer_prefetch(
    prev_expert_logits: &[f32],
    current_layer_idx: usize,
    total_layers: usize,
    os_mem: OsMemorySnapshot,
    cfg: &PrefetchPlannerConfig,
) -> Result<PrefetchPlan, EarlyExitError> {
    if total_layers == 0 || current_layer_idx >= total_layers {
        return Err(AdaptiveDepthError::InvalidLayer.into());
    }
    if cfg.bytes_per_expert == 0 {
        return Err(AdaptiveDepthError::InvalidBudget.into());
    }
    if cfg.min_free_ram_floor_bytes < FLM05_MIN_FREE_RAM_BYTES {
        return Err(EarlyExitError::InvalidPrefetchConfig(
            "min_free_ram_floor_bytes cannot undercut FLM-05 1 GiB floor",
        ));
    }
    if !cfg.enabled {
        return Ok(PrefetchPlan {
            target_layer_idx: None,
            experts: Vec::new(),
            reserved_bytes: 0,
            effective_budget_bytes: 0,
            skip_reason: Some(PrefetchSkipReason::DisabledByDefault),
        });
    }
    if current_layer_idx + 1 >= total_layers {
        return Ok(PrefetchPlan {
            target_layer_idx: None,
            experts: Vec::new(),
            reserved_bytes: 0,
            effective_budget_bytes: 0,
            skip_reason: Some(PrefetchSkipReason::LastLayer),
        });
    }
    let avail_bytes = os_mem.available_phys_mib.saturating_mul(1024 * 1024);
    if os_mem.below_safety_floor || avail_bytes <= cfg.min_free_ram_floor_bytes {
        return Ok(PrefetchPlan {
            target_layer_idx: None,
            experts: Vec::new(),
            reserved_bytes: 0,
            effective_budget_bytes: 0,
            skip_reason: Some(PrefetchSkipReason::BelowRamFloor),
        });
    }

    let safe_surplus = avail_bytes
        .saturating_sub(cfg.min_free_ram_floor_bytes)
        .saturating_sub(cfg.headroom_reserve_bytes);
    let effective_budget = cfg.explicit_ram_budget_bytes.min(safe_surplus);
    if effective_budget < cfg.bytes_per_expert || cfg.top_k == 0 {
        return Ok(PrefetchPlan {
            target_layer_idx: None,
            experts: Vec::new(),
            reserved_bytes: 0,
            effective_budget_bytes: effective_budget,
            skip_reason: Some(PrefetchSkipReason::InsufficientBudget),
        });
    }

    let experts = moe_prefetch_plan(
        prev_expert_logits,
        cfg.top_k,
        effective_budget,
        cfg.bytes_per_expert,
    )?;
    let reserved_bytes = (experts.len() as u64).saturating_mul(cfg.bytes_per_expert);
    Ok(PrefetchPlan {
        target_layer_idx: Some(current_layer_idx + 1),
        experts,
        reserved_bytes,
        effective_budget_bytes: effective_budget,
        skip_reason: None,
    })
}

/// Bounded ring tracking pre-gating prefetch hit/waste metrics for `P-SWP-7` A/B runs.
#[derive(Debug, Clone, Default)]
pub struct PrefetchHitTracker {
    hits: u64,
    prefetched: u64,
    samples: usize,
}

impl PrefetchHitTracker {
    /// Records one layer's predicted vs actually routed expert sets (bounded window).
    pub fn record(&mut self, predicted: &[usize], actual: &[usize]) {
        if self.samples >= MAX_PREFETCH_HISTORY {
            return;
        }
        let h = predicted.iter().filter(|id| actual.contains(id)).count() as u64;
        self.hits = self.hits.saturating_add(h);
        self.prefetched = self.prefetched.saturating_add(predicted.len() as u64);
        self.samples += 1;
    }

    /// Fraction of prefetched experts that were actually routed (`0.0` when empty).
    #[must_use]
    pub fn precision(&self) -> f64 {
        if self.prefetched == 0 {
            return 0.0;
        }
        (self.hits as f64) / (self.prefetched as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calm_calibrated_gate_fails_closed_when_uncalibrated_and_exits_when_confident() {
        let logits = [12.0f32, 1.0, 0.5, 0.0];
        let uncal = CalmCalibrationProfile {
            calibration_samples: 8,
            ..Default::default()
        };
        let d0 = calm_calibrate_and_gate(&logits, &uncal, 10, 32).unwrap();
        assert!(!d0.should_exit);
        assert!(d0.uncalibrated_fallback);

        let cal = CalmCalibrationProfile {
            temperature: 1.0,
            prob_threshold: 0.90,
            margin_threshold: 0.80,
            min_layer_floor: 6,
            calibration_samples: 128,
            min_calibration_samples: 64,
        };
        let d1 = calm_calibrate_and_gate(&logits, &cal, 10, 32).unwrap();
        assert!(d1.should_exit);
        assert!(!d1.uncalibrated_fallback);
        assert!(d1.calibrated_top1_prob > 0.99);

        let mut tracker = CalmExitTracker::default();
        tracker.record(10, 32, true);
        tracker.record(32, 32, false);
        assert!((tracker.effective_depth_ratio() - (42.0 / 64.0)).abs() < 1e-6);

        assert!(matches!(
            calm_calibrate_and_gate(
                &logits,
                &CalmCalibrationProfile {
                    temperature: 0.0,
                    ..cal
                },
                10,
                32
            ),
            Err(EarlyExitError::InvalidCalibration(_))
        ));
    }

    #[test]
    fn layerskip_verify_contract_enforces_attestation_and_computes_bonus() {
        let unattested = LayerSkipDraftBatch {
            draft_layer_idx: 4,
            full_layers: 32,
            draft_tokens: vec![7, 8],
            max_draft_len: 8,
            model_supports_layerskip: false,
        };
        assert!(matches!(
            verify_layerskip_batch(&unattested, &[7, 8, 9]),
            Err(EarlyExitError::InvalidDraftBatch(_))
        ));

        let batch = LayerSkipDraftBatch {
            model_supports_layerskip: true,
            ..unattested
        };
        let ok = verify_layerskip_batch(&batch, &[7, 8, 9]).unwrap();
        assert!(ok.all_matched);
        assert_eq!(ok.accepted_prefix, 2);
        assert_eq!(ok.bonus_token, Some(9));
        assert!((ok.accept_rate - 1.0).abs() < 1e-6);

        let partial = verify_layerskip_batch(&batch, &[7, 99, 9]).unwrap();
        assert!(!partial.all_matched);
        assert_eq!(partial.accepted_prefix, 1);
        assert_eq!(partial.first_mismatch, Some(1));
        assert_eq!(partial.bonus_token, None);
    }

    #[test]
    fn mod_routing_caps_tokens_and_preserves_sink_positions() {
        let cfg = ModBudgetConfig {
            capacity_ratio: 0.8,
            max_routed_tokens: 3,
            always_route_positions: vec![0],
        };
        let plan = plan_mod_routing_with_budget(&[0.1, 0.9, 0.2, 0.8, 0.7], &cfg).unwrap();
        assert_eq!(plan.routed_indices, vec![0, 1, 3]);
        assert_eq!(plan.skipped_indices, vec![2, 4]);
        assert!((plan.compute_fraction - 0.6).abs() < 1e-6);
    }

    #[test]
    fn prefetch_planner_enforces_disabled_default_and_1gib_flm05_floor() {
        let roomy = OsMemorySnapshot {
            total_phys_mib: 16384,
            available_phys_mib: 4096,
            below_safety_floor: false,
        };
        let def_cfg = PrefetchPlannerConfig::default();
        let skipped = plan_next_layer_prefetch(&[1.0, 2.0, 3.0], 2, 32, roomy, &def_cfg).unwrap();
        assert_eq!(
            skipped.skip_reason,
            Some(PrefetchSkipReason::DisabledByDefault)
        );
        assert!(skipped.experts.is_empty());

        let on_cfg = PrefetchPlannerConfig {
            enabled: true,
            top_k: 3,
            bytes_per_expert: 100 * 1024 * 1024,
            explicit_ram_budget_bytes: 250 * 1024 * 1024,
            min_free_ram_floor_bytes: FLM05_MIN_FREE_RAM_BYTES,
            headroom_reserve_bytes: 256 * 1024 * 1024,
        };
        let tight = OsMemorySnapshot {
            total_phys_mib: 8192,
            available_phys_mib: 900,
            below_safety_floor: true,
        };
        let blocked = plan_next_layer_prefetch(&[1.0, 2.0, 3.0], 2, 32, tight, &on_cfg).unwrap();
        assert_eq!(blocked.skip_reason, Some(PrefetchSkipReason::BelowRamFloor));
        assert!(blocked.experts.is_empty());

        let undercut = PrefetchPlannerConfig {
            min_free_ram_floor_bytes: FLM05_MIN_FREE_RAM_BYTES - 1,
            ..on_cfg.clone()
        };
        assert!(matches!(
            plan_next_layer_prefetch(&[1.0, 2.0], 2, 32, roomy, &undercut),
            Err(EarlyExitError::InvalidPrefetchConfig(_))
        ));

        let ok = plan_next_layer_prefetch(&[0.5, 4.0, 2.5, 1.0], 2, 32, roomy, &on_cfg).unwrap();
        assert_eq!(ok.target_layer_idx, Some(3));
        assert_eq!(ok.experts, vec![1, 2]);
        assert_eq!(ok.reserved_bytes, 200 * 1024 * 1024);
        assert!(ok.skip_reason.is_none());

        let mut hit = PrefetchHitTracker::default();
        hit.record(&ok.experts, &[1, 3]);
        assert!((hit.precision() - 0.5).abs() < 1e-6);
    }
}
