// =============================================================================
// File: crates/nexus-runtime/src/kv_tier_accounting.rs
// Purpose: Tiered KV cache policy helpers:
//   - Honest 4-bucket HorizonKV memory accounting (`ashhart/HKV`, MIT + issue #1).
//   - Uniform `s=2` batch-synchronized StrideKV refresh planner (`iPPLab/StrideKV`,
//     Apache-2.0; realistic +34.4%-66.0% vs ShadowKV, NOT headline 26x).
//   - Ollama MLX disk-cache descriptor (`OLLAMA_KV_CACHE_DISK_TTL` / `SIZE`).
// Security controls (CWE-20, CWE-190, CWE-400; NIST SI-10/SC-5; OWASP ASVS V5.1).
// =============================================================================

//! Honest 4-bucket KV accounting, StrideKV batch planner & Ollama disk KV config.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_STRIDE: u32 = 2;
pub const MAX_BATCH_SIZE: u32 = 1024;
pub const MAX_STRIDE: u32 = 16;

#[derive(Debug, Error)]
pub enum KvTierError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("byte counter overflow")]
    Overflow,
}

/// Honest 4-bucket memory receipt (`ashhart/HKV/issues/1`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KvFourBucketReceipt {
    pub model_id: String,
    pub context_tokens: u64,
    pub model_weights_bytes: u64,
    pub ssm_linear_state_bytes: u64,
    pub active_hot_kv_bytes: u64,
    pub cold_ssd_paged_bytes: u64,
    #[serde(default)]
    pub prefill_duration_ms: u64,
    #[serde(default)]
    pub reopen_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KvFourBucketSummary {
    pub total_live_ram_vram_bytes: u64,
    pub total_all_tiers_bytes: u64,
    pub honest: bool,
    pub notes: &'static str,
}

pub fn validate_kv_receipt(r: &KvFourBucketReceipt) -> Result<KvFourBucketSummary, KvTierError> {
    if r.model_id.trim().is_empty() {
        return Err(KvTierError::Invalid("model_id required"));
    }
    if r.context_tokens == 0 {
        return Err(KvTierError::Invalid("context_tokens must be > 0"));
    }
    if r.model_weights_bytes == 0 {
        return Err(KvTierError::Invalid(
            "model_weights_bytes must be > 0 (refuse partial headline stats)",
        ));
    }
    if r.cold_ssd_paged_bytes > 0 && r.active_hot_kv_bytes == 0 {
        return Err(KvTierError::Invalid(
            "active_hot_kv_bytes must be > 0 when cold_ssd_paged_bytes > 0 (HKV/issues/1)",
        ));
    }
    let live = r
        .model_weights_bytes
        .checked_add(r.ssm_linear_state_bytes)
        .and_then(|v| v.checked_add(r.active_hot_kv_bytes))
        .ok_or(KvTierError::Overflow)?;
    let total = live
        .checked_add(r.cold_ssd_paged_bytes)
        .ok_or(KvTierError::Overflow)?;
    Ok(KvFourBucketSummary {
        total_live_ram_vram_bytes: live,
        total_all_tiers_bytes: total,
        honest: true,
        notes: "Reports all 4 buckets: weights, SSM/linear state, active hot decode KV, and cold SSD bytes.",
    })
}

/// Request for uniform batch-synchronized periodic KV refresh (`StrideKV`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StrideKvRequest {
    pub batch_size: u32,
    pub decode_step: u64,
    #[serde(default)]
    pub stride: u32,
    #[serde(default)]
    pub per_request_miss_rate_bps: u32,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrideKvDecision {
    pub refresh_batch: bool,
    pub mode: &'static str,
    pub estimated_adaptive_stall_bps: u32,
    pub periodic_refresh_rate_bps: u32,
    pub honest_gain_note: &'static str,
}

pub fn plan_stride_kv_step(req: &StrideKvRequest) -> Result<StrideKvDecision, KvTierError> {
    if req.batch_size == 0 || req.batch_size > MAX_BATCH_SIZE {
        return Err(KvTierError::Invalid("batch_size must be in 1..=1024"));
    }
    if req.per_request_miss_rate_bps > 10_000 {
        return Err(KvTierError::Invalid(
            "per_request_miss_rate_bps must be in 0..=10000",
        ));
    }
    let stride = if req.stride == 0 {
        DEFAULT_STRIDE
    } else {
        req.stride
    };
    if stride > MAX_STRIDE {
        return Err(KvTierError::Invalid("stride must be in 1..=16"));
    }
    let stay = 1.0 - f64::from(req.per_request_miss_rate_bps) / 10_000.0;
    let adaptive_stall = ((1.0 - stay.powi(req.batch_size as i32)) * 10_000.0)
        .round()
        .clamp(0.0, 10_000.0) as u32;
    if !req.enabled {
        return Ok(StrideKvDecision {
            refresh_batch: true,
            mode: "disabled_default_always_refresh",
            estimated_adaptive_stall_bps: adaptive_stall,
            periodic_refresh_rate_bps: 10_000,
            honest_gain_note: "Opt-in default off; realistic paper gain vs ShadowKV is +34.4%-66.0%, not headline 26x.",
        });
    }
    Ok(StrideKvDecision {
        refresh_batch: req.decode_step.is_multiple_of(u64::from(stride)),
        mode: "batch_sync_periodic",
        estimated_adaptive_stall_bps: adaptive_stall,
        periodic_refresh_rate_bps: 10_000 / stride,
        honest_gain_note: "Uniform batch-synchronized refresh; realistic gain vs ShadowKV is +34.4%-66.0%, not 26x.",
    })
}

/// Ollama v0.40.22+ disk KV-cache configuration hints surfaced in Settings (`CCR-2`).
#[derive(Debug, Clone, Serialize)]
pub struct OllamaDiskKvHint {
    pub env_var: &'static str,
    pub default_value: &'static str,
    pub description: &'static str,
}

#[must_use]
pub fn ollama_disk_kv_hints() -> Vec<OllamaDiskKvHint> {
    vec![
        OllamaDiskKvHint {
            env_var: "OLLAMA_KV_CACHE_DISK_TTL",
            default_value: "24h",
            description: "How long saved MLX KV-cache sessions remain on disk before eviction.",
        },
        OllamaDiskKvHint {
            env_var: "OLLAMA_KV_CACHE_DISK_SIZE",
            default_value: "0",
            description: "Maximum disk bytes for saved MLX KV caches (0 disables disk caching).",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_honest_4bucket_receipt_and_stride_plan() {
        let bad = KvFourBucketReceipt {
            model_id: "qwen4".into(),
            context_tokens: 1_048_576,
            model_weights_bytes: 20_000,
            ssm_linear_state_bytes: 1_000,
            active_hot_kv_bytes: 0,
            cold_ssd_paged_bytes: 11_000,
            prefill_duration_ms: 0,
            reopen_duration_ms: 0,
        };
        assert!(validate_kv_receipt(&bad).is_err());

        let good = KvFourBucketReceipt {
            active_hot_kv_bytes: 52,
            ..bad
        };
        let sum = validate_kv_receipt(&good).unwrap();
        assert!(sum.honest);
        assert_eq!(sum.total_live_ram_vram_bytes, 21_052);
        assert_eq!(sum.total_all_tiers_bytes, 32_052);

        let d1 = plan_stride_kv_step(&StrideKvRequest {
            batch_size: 32,
            decode_step: 1,
            stride: 2,
            per_request_miss_rate_bps: 550,
            enabled: true,
        })
        .unwrap();
        assert!(!d1.refresh_batch);
        assert!(d1.estimated_adaptive_stall_bps >= 8000);
        assert_eq!(ollama_disk_kv_hints().len(), 2);
    }
}
