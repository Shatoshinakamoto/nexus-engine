//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/farm_placement.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: MDC-15 (MULTI-DEVICE-COMPUTE-PLAN.md) — link-latency/bandwidth-aware
//          pipeline stage placement across paired farm peers, MDC-SR-7
//          recomputation spot-check verification, and the decision to fall back to
//          local execution when a remote stage fails or drifts. Decisions only: it
//          starts, sends and moves nothing.
// Inputs:  paired peer link measurements, layer stage sizes, and optional
//          remote vs local activation samples for spot-checking.
// Outputs: deterministic `FarmPlacementPlan`, `SpotCheckVerdict`, and
//          failover `FarmStageAssignment` decisions.
// Trust boundary: remote peers are untrusted for correctness even when paired
//          (MDC-SR-7); unpaired peers are always refused (MDC-D7).
// Security controls:
//   - MDC-D7 / NIST AC-3: unpaired peers are never selected; activations never
//     leave the owner's paired fleet.
//   - MDC-SR-7 / NIST SI-7: configurable spot-check rate compares remote
//     activations against local recomputation and flags drift or non-finite
//     values (NaN/Inf).
//   - CWE-400 / CWE-190: bounded peer/stage counts, non-negative finite rates,
//     fail-closed fallback to local execution on any missing/bad input.
// Dependencies: std + serde only. No network sockets created here.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Upper bounds for planner inputs (CWE-400).
pub const MAX_FARM_PEERS: usize = 64;
pub const MAX_FARM_STAGES: usize = 256;
/// Default maximum allowed absolute activation drift during spot-checks.
pub const DEFAULT_SPOT_CHECK_TOL: f32 = 1e-3;
/// Default spot-check rate (1 in 10 remote stage steps, 0.1).
pub const DEFAULT_SPOT_CHECK_RATE: f64 = 0.1;

/// Measured link and compute capabilities of one node in a farm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FarmPeerLink {
    pub peer_id: String,
    /// Must be true for remote peers (`MDC-D7`); always true for local node.
    pub paired: bool,
    pub is_local: bool,
    /// Measured round-trip latency in milliseconds (0 for local).
    pub rtt_ms: f64,
    /// Measured payload bandwidth in MiB/s (`f64::INFINITY` or ignored for local).
    pub bandwidth_mib_s: f64,
    /// Effective stage throughput in GiB/s of weights processed per token.
    pub compute_gib_s: f64,
    /// Available memory budget on this peer for staged layers (bytes).
    pub memory_budget_bytes: u64,
    /// True if the peer is currently healthy and eligible.
    pub healthy: bool,
}

/// One contiguous range of layers to place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FarmStageRequest {
    pub stage_id: usize,
    pub layer_start: usize,
    pub layer_end: usize,
    /// Bytes of weights required resident on the peer for this stage.
    pub weight_bytes: u64,
    /// Activation payload bytes sent AND returned (per direction).
    pub activation_bytes: u64,
    /// Local compute cost if executed locally (e.g. disk-stream penalty reflected in `local_ms`).
    pub local_est_ms_x1000: u64,
}

/// Placement outcome for one stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum FarmStageAssignment {
    Local {
        est_ms: f64,
        reason: String,
    },
    Remote {
        peer_id: String,
        est_ms: f64,
        est_net_ms: f64,
        est_compute_ms: f64,
        reason: String,
    },
    FallbackLocal {
        failed_peer_id: String,
        est_ms: f64,
        reason: String,
    },
}

/// Complete placement plan for a pipeline across paired farm peers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FarmPlacementPlan {
    pub assignments: Vec<(usize, FarmStageAssignment)>,
    pub rejected_peers: Vec<(String, String)>,
    pub total_est_ms: f64,
}

/// Result of a `MDC-SR-7` remote activation spot-check against local recomputation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum SpotCheckVerdict {
    Match { max_abs_diff: f32 },
    Drift { max_abs_diff: f32, tolerance: f32 },
    ShapeMismatch { local_len: usize, remote_len: usize },
    NonFinite,
}

impl SpotCheckVerdict {
    pub fn is_ok(&self) -> bool {
        matches!(self, SpotCheckVerdict::Match { .. })
    }
}

/// Estimates one-step remote stage latency (RTT + two-way activation transfer + compute) in ms.
/// Returns `None` if link/compute numbers are invalid or non-positive.
pub fn estimate_remote_stage_ms(
    peer: &FarmPeerLink,
    stage: &FarmStageRequest,
) -> Option<(f64, f64, f64)> {
    if !peer.rtt_ms.is_finite()
        || peer.rtt_ms < 0.0
        || !peer.bandwidth_mib_s.is_finite()
        || peer.bandwidth_mib_s <= 0.0
        || !peer.compute_gib_s.is_finite()
        || peer.compute_gib_s <= 0.0
    {
        return None;
    }
    let two_way_mib = (stage.activation_bytes as f64) * 2.0 / (1024.0 * 1024.0);
    let transfer_ms = (two_way_mib / peer.bandwidth_mib_s) * 1000.0;
    let net_ms = peer.rtt_ms + transfer_ms;
    let weight_gib = (stage.weight_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let compute_ms = (weight_gib / peer.compute_gib_s) * 1000.0;
    Some((net_ms + compute_ms, net_ms, compute_ms))
}

/// Plans pipeline stage placement across paired, healthy farm peers (`MDC-15`, `MDC-D7`).
///
/// A stage is placed remotely ONLY when a paired, healthy peer has enough remaining memory
/// budget AND strictly beats the local execution estimate (including RTT and transfer cost).
pub fn plan_farm_pipeline(
    peers: &[FarmPeerLink],
    stages: &[FarmStageRequest],
) -> Result<FarmPlacementPlan, String> {
    if peers.len() > MAX_FARM_PEERS || stages.len() > MAX_FARM_STAGES {
        return Err("farm planner input exceeds bounded cap".into());
    }
    let mut rejected = Vec::new();
    let mut eligible: Vec<(&FarmPeerLink, u64)> = Vec::new();
    for p in peers {
        if p.is_local {
            continue;
        }
        if !p.paired {
            rejected.push((p.peer_id.clone(), "unpaired peer refused".into()));
            continue;
        }
        if !p.healthy {
            rejected.push((p.peer_id.clone(), "peer unhealthy".into()));
            continue;
        }
        eligible.push((p, p.memory_budget_bytes));
    }

    let mut assignments = Vec::with_capacity(stages.len());
    let mut total_est_ms = 0.0;
    for s in stages {
        let local_ms = (s.local_est_ms_x1000 as f64) / 1000.0;
        let mut best: Option<(usize, f64, f64, f64)> = None;
        for (idx, (p, rem)) in eligible.iter().enumerate() {
            if *rem < s.weight_bytes {
                continue;
            }
            let Some((total_ms, net_ms, compute_ms)) = estimate_remote_stage_ms(p, s) else {
                continue;
            };
            if total_ms < local_ms {
                let replace = best.is_none_or(|(_, bt, _, _)| total_ms < bt);
                if replace {
                    best = Some((idx, total_ms, net_ms, compute_ms));
                }
            }
        }
        if let Some((idx, est_ms, est_net_ms, est_compute_ms)) = best {
            eligible[idx].1 = eligible[idx].1.saturating_sub(s.weight_bytes);
            total_est_ms += est_ms;
            assignments.push((
                s.stage_id,
                FarmStageAssignment::Remote {
                    peer_id: eligible[idx].0.peer_id.clone(),
                    est_ms,
                    est_net_ms,
                    est_compute_ms,
                    reason: format!(
                        "paired peer faster than local ({est_ms:.2}ms < {local_ms:.2}ms)"
                    ),
                },
            ));
        } else {
            total_est_ms += local_ms;
            assignments.push((
                s.stage_id,
                FarmStageAssignment::Local {
                    est_ms: local_ms,
                    reason: "no paired peer beat local estimate within memory budget".into(),
                },
            ));
        }
    }

    Ok(FarmPlacementPlan {
        assignments,
        rejected_peers: rejected,
        total_est_ms,
    })
}

/// Deterministic decision whether step `step` should be spot-checked locally (`MDC-SR-7`).
/// `rate` is clamped to `[0.0, 1.0]`. A rate of `0.0` disables spot checks; `1.0` checks every step.
pub fn should_spot_check(step: u64, rate: f64) -> bool {
    if !rate.is_finite() || rate <= 0.0 {
        return false;
    }
    if rate >= 1.0 {
        return true;
    }
    // Simple bijective mixing over the step counter (deterministic, no bias across small steps).
    let mut x = step.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let frac = (x >> 11) as f64 / ((1u64 << 53) as f64);
    frac < rate
}

/// Compares a remote stage activation vector against a local recomputation (`MDC-SR-7`).
/// Fails closed on shape mismatch, non-finite tolerance, or any NaN/Inf element.
pub fn verify_spot_check(local: &[f32], remote: &[f32], tol: f32) -> SpotCheckVerdict {
    if local.len() != remote.len() {
        return SpotCheckVerdict::ShapeMismatch {
            local_len: local.len(),
            remote_len: remote.len(),
        };
    }
    if !tol.is_finite() || tol < 0.0 {
        return SpotCheckVerdict::NonFinite;
    }
    let mut max_diff = 0.0f32;
    for (a, b) in local.iter().zip(remote.iter()) {
        if !a.is_finite() || !b.is_finite() {
            return SpotCheckVerdict::NonFinite;
        }
        let d = (a - b).abs();
        if d > max_diff {
            max_diff = d;
        }
    }
    if max_diff <= tol {
        SpotCheckVerdict::Match {
            max_abs_diff: max_diff,
        }
    } else {
        SpotCheckVerdict::Drift {
            max_abs_diff: max_diff,
            tolerance: tol,
        }
    }
}

/// Moves a failed remote stage back to local execution (`MDC-15` failover).
pub fn fallback_failed_stage(
    stage: &FarmStageRequest,
    failed_peer_id: &str,
    reason: &str,
) -> FarmStageAssignment {
    FarmStageAssignment::FallbackLocal {
        failed_peer_id: failed_peer_id.to_string(),
        est_ms: (stage.local_est_ms_x1000 as f64) / 1000.0,
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(
        id: &str,
        paired: bool,
        healthy: bool,
        rtt: f64,
        bw: f64,
        gib_s: f64,
        mem_gib: u64,
    ) -> FarmPeerLink {
        FarmPeerLink {
            peer_id: id.into(),
            paired,
            is_local: false,
            rtt_ms: rtt,
            bandwidth_mib_s: bw,
            compute_gib_s: gib_s,
            memory_budget_bytes: mem_gib << 30,
            healthy,
        }
    }

    fn stage(id: usize, weight_gib: u64, act_bytes: u64, local_ms: f64) -> FarmStageRequest {
        FarmStageRequest {
            stage_id: id,
            layer_start: id * 8,
            layer_end: (id + 1) * 8,
            weight_bytes: weight_gib << 30,
            activation_bytes: act_bytes,
            local_est_ms_x1000: (local_ms * 1000.0) as u64,
        }
    }

    #[test]
    fn unpaired_and_unhealthy_peers_are_refused() {
        let peers = vec![
            peer("stranger", false, true, 0.2, 1000.0, 500.0, 64),
            peer("sick", true, false, 0.2, 1000.0, 500.0, 64),
        ];
        let plan = plan_farm_pipeline(&peers, &[stage(0, 4, 8192, 50.0)]).unwrap();
        assert_eq!(plan.rejected_peers.len(), 2);
        assert!(matches!(
            plan.assignments[0].1,
            FarmStageAssignment::Local { .. }
        ));
    }

    #[test]
    fn fast_lan_offloads_while_slow_wan_keeps_local() {
        let lan = peer("lan-gpu", true, true, 0.5, 500.0, 200.0, 16);
        let wan = peer("wan-gpu", true, true, 80.0, 10.0, 200.0, 16);
        let s = stage(0, 4, 16 * 1024, 50.0); // 4 GiB @ 200 GiB/s = 20ms compute + ~0.5ms LAN = 20.5ms < 50ms
        let lan_plan = plan_farm_pipeline(&[lan], std::slice::from_ref(&s)).unwrap();
        assert!(matches!(
            &lan_plan.assignments[0].1,
            FarmStageAssignment::Remote { peer_id, .. } if peer_id == "lan-gpu"
        ));
        let wan_plan = plan_farm_pipeline(&[wan], &[s]).unwrap();
        assert!(matches!(
            wan_plan.assignments[0].1,
            FarmStageAssignment::Local { .. }
        ));
    }

    #[test]
    fn memory_budget_and_failover_keep_work_local() {
        let p = peer("lan-a", true, true, 0.5, 500.0, 200.0, 10);
        let stages = vec![stage(0, 6, 4096, 80.0), stage(1, 6, 4096, 80.0)];
        let plan = plan_farm_pipeline(&[p], &stages).unwrap();
        assert!(matches!(
            plan.assignments[0].1,
            FarmStageAssignment::Remote { .. }
        ));
        assert!(matches!(
            plan.assignments[1].1,
            FarmStageAssignment::Local { .. }
        ));
        let fb = fallback_failed_stage(&stages[0], "lan-a", "spot-check drift");
        assert!(
            matches!(fb, FarmStageAssignment::FallbackLocal { failed_peer_id, .. } if failed_peer_id == "lan-a")
        );
    }

    #[test]
    fn spot_check_rejects_drift_shape_mismatch_and_non_finite() {
        assert!(verify_spot_check(&[1.0, 2.0], &[1.0005, 1.9998], DEFAULT_SPOT_CHECK_TOL).is_ok());
        assert!(matches!(
            verify_spot_check(&[1.0, 2.0], &[1.01, 2.0], DEFAULT_SPOT_CHECK_TOL),
            SpotCheckVerdict::Drift { .. }
        ));
        assert!(matches!(
            verify_spot_check(&[1.0], &[1.0, 2.0], DEFAULT_SPOT_CHECK_TOL),
            SpotCheckVerdict::ShapeMismatch { .. }
        ));
        assert_eq!(
            verify_spot_check(&[1.0], &[f32::NAN], DEFAULT_SPOT_CHECK_TOL),
            SpotCheckVerdict::NonFinite
        );
        assert_eq!(
            verify_spot_check(&[1.0], &[f32::INFINITY], DEFAULT_SPOT_CHECK_TOL),
            SpotCheckVerdict::NonFinite
        );
        assert!(!should_spot_check(0, 0.0));
        assert!(should_spot_check(42, 1.0));
        let hits = (0..1000)
            .filter(|&i| should_spot_check(i, DEFAULT_SPOT_CHECK_RATE))
            .count();
        assert!(
            (50..=160).contains(&hits),
            "unexpected spot-check rate hits={hits}"
        );
    }
}
