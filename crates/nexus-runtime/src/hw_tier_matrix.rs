// =============================================================================
// File: crates/nexus-runtime/src/hw_tier_matrix.rs
// Purpose: 3-axis hardware placement (20 PU classes x DDR3..6/HBM/SRAM x
//          HDD/SSD/NVMe), Dory 2.0 homogeneous k-pool isolation (`173->67`),
//          MaxxBot `unload_after_tick` (`CCR-5`), Smith Chart Möbius `Γ`, and
//          BloodV2 `bv2-ir-v1` target descriptors.
// Security controls (CWE-20, CWE-400; NIST CM-7/SC-5/SI-10).
// =============================================================================

//! 3-axis hardware placement, `Dory 2.0` `k`-pools, Möbius `Γ` & `BloodV2` metadata.

use serde::{Deserialize, Serialize};
use thiserror::Error;

const VALID_PUS: &[&str] = &[
    "cpu",
    "gpu",
    "ppu",
    "apu",
    "spu",
    "npu",
    "tpu",
    "lpu",
    "mcu",
    "isp",
    "security_proc",
    "asic",
    "fpga",
    "dpu",
    "wse",
    "neuromorphic",
    "photonic",
    "qpu",
    "tsu",
    "biological",
];

const VALID_RAMS: &[&str] = &[
    "ddr3", "ddr4", "ddr5", "ddr6", "lpddr5x", "hbm3e", "hbm4", "sram",
];

const VALID_STORAGE: &[&str] = &["hdd", "sata_ssd", "nvme_gen3", "nvme_gen4", "nvme_gen5"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HwPlacementRequest {
    pub pu_class: String,
    pub ram_tier: String,
    pub storage_tier: String,
    #[serde(default)]
    pub stream_moe_from_disk: bool,
    #[serde(default)]
    pub loop_k: u8,
    #[serde(default)]
    pub unload_after_tick: bool,
    pub fetch_ms: f64,
    pub compute_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HwPlacementDecision {
    pub allowed: bool,
    pub pool_tag: String,
    pub reason: &'static str,
    pub mobius_gamma: f64,
    pub mobius_abs_gamma: f64,
    pub unload_after_tick: bool,
    pub bloodv2_verified_targets: &'static [&'static str],
}

#[derive(Debug, Error)]
pub enum HwTierError {
    #[error("{0}")]
    Invalid(&'static str),
}

pub fn evaluate_hw_placement(req: &HwPlacementRequest) -> Result<HwPlacementDecision, HwTierError> {
    if !VALID_PUS.contains(&req.pu_class.as_str()) {
        return Err(HwTierError::Invalid("unknown pu_class"));
    }
    if !VALID_RAMS.contains(&req.ram_tier.as_str()) {
        return Err(HwTierError::Invalid("unknown ram_tier"));
    }
    if !VALID_STORAGE.contains(&req.storage_tier.as_str()) {
        return Err(HwTierError::Invalid("unknown storage_tier"));
    }
    if req.loop_k > 4 {
        return Err(HwTierError::Invalid(
            "loop_k must be in 0..=4 (0=non-looped)",
        ));
    }
    if !req.fetch_ms.is_finite()
        || !req.compute_ms.is_finite()
        || req.fetch_ms < 0.0
        || req.compute_ms <= 0.0
    {
        return Err(HwTierError::Invalid(
            "fetch_ms must be finite >= 0 and compute_ms must be finite > 0",
        ));
    }
    // Normalize by max(fetch_ms, compute_ms) so extreme finite magnitudes never overflow to NaN (CWE-190, HWOPT-03).
    let scale = req.fetch_ms.max(req.compute_ms);
    let nf = req.fetch_ms / scale;
    let nc = req.compute_ms / scale;
    let gamma = ((nf - nc) / (nf + nc)).clamp(-1.0, 1.0);
    let abs_g = gamma.abs();
    let pool_tag = if req.loop_k > 0 {
        format!("loop-k-{}", req.loop_k)
    } else {
        "standard".into()
    };
    let targets = &["rust", "c", "go", "ts", "python"];
    if req.stream_moe_from_disk && matches!(req.storage_tier.as_str(), "hdd" | "sata_ssd") {
        return Ok(HwPlacementDecision {
            allowed: false,
            pool_tag,
            reason: "MoE cold-expert streaming requires PCIe NVMe (Gen3/4/5); HDD/SATA causes severe stall mismatch",
            mobius_gamma: gamma,
            mobius_abs_gamma: abs_g,
            unload_after_tick: req.unload_after_tick,
            bloodv2_verified_targets: targets,
        });
    }
    Ok(HwPlacementDecision {
        allowed: true,
        pool_tag,
        reason: "placement permitted; isolate looped requests by pool_tag to avoid 173->67 tok/s slowdown",
        mobius_gamma: gamma,
        mobius_abs_gamma: abs_g,
        unload_after_tick: req.unload_after_tick,
        bloodv2_verified_targets: targets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_hdd_moe_and_isolates_loop_pools() {
        let rej = evaluate_hw_placement(&HwPlacementRequest {
            pu_class: "gpu".into(),
            ram_tier: "ddr5".into(),
            storage_tier: "hdd".into(),
            stream_moe_from_disk: true,
            loop_k: 0,
            unload_after_tick: false,
            fetch_ms: 500.0,
            compute_ms: 10.0,
        })
        .unwrap();
        assert!(!rej.allowed);

        let ok = evaluate_hw_placement(&HwPlacementRequest {
            pu_class: "gpu".into(),
            ram_tier: "hbm3e".into(),
            storage_tier: "nvme_gen4".into(),
            stream_moe_from_disk: true,
            loop_k: 2,
            unload_after_tick: true,
            fetch_ms: 10.0,
            compute_ms: 10.0,
        })
        .unwrap();
        assert!(ok.allowed);
        assert_eq!(ok.pool_tag, "loop-k-2");
        assert_eq!(ok.mobius_abs_gamma, 0.0);
        assert_eq!(ok.bloodv2_verified_targets.len(), 5);

        let extreme = evaluate_hw_placement(&HwPlacementRequest {
            pu_class: "gpu".into(),
            ram_tier: "hbm3e".into(),
            storage_tier: "nvme_gen4".into(),
            stream_moe_from_disk: true,
            loop_k: 0,
            unload_after_tick: false,
            fetch_ms: 1e300,
            compute_ms: 1e-300,
        })
        .unwrap();
        assert!(extreme.mobius_gamma.is_finite());
        assert_eq!(extreme.mobius_gamma, 1.0);
    }
}
