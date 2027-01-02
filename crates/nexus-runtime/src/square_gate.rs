// =============================================================================
// File: crates/nexus-runtime/src/square_gate.rs
// Purpose: 4-Corner Speed / Accuracy / Usage / Hardware-Floor & Anti-Bloat
//          evaluator (`evaluate_square_gate`), enforcing `NBS-12` non-collapsing
//          axes, `Black-Hole v7.1` stock/flow + 4-bucket KV accounting,
//          `FLM-05` 1 GiB free OS RAM floor, and `ACC` paired-CI switchable rule.
// Security: CWE-20 (Input Validation), CWE-400 (Resource Bounds).
// =============================================================================

//! 4-Corner Square Gate evaluator (`NBS-12`, `Black-Hole v7.1`, `FLM-05`, `ACC`).

use serde::{Deserialize, Serialize};

/// `FLM-05`: minimum free OS RAM floor (`1 GiB`).
pub const FLM05_MIN_FREE_OS_RAM_BYTES: u64 = 1024 * 1024 * 1024;

/// `Black-Hole v7.1` 4-bucket KV memory accounting (`HKV/issues/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FourBucketKvBytes {
    /// Static model weights in bytes.
    pub weights_bytes: u64,
    /// SSM / linear-attention recurrent state in bytes.
    pub ssm_linear_state_bytes: u64,
    /// Active hot decode KV cache in bytes.
    pub hot_decode_kv_bytes: u64,
    /// Cold SSD offloaded KV bytes.
    pub cold_ssd_bytes: u64,
}

impl FourBucketKvBytes {
    /// Total resident RAM bytes across weights, SSM state, and hot decode KV.
    pub fn resident_ram_bytes(&self) -> u64 {
        self.weights_bytes
            .saturating_add(self.ssm_linear_state_bytes)
            .saturating_add(self.hot_decode_kv_bytes)
    }

    /// Total bytes across all 4 buckets including cold SSD.
    pub fn total_bytes(&self) -> u64 {
        self.resident_ram_bytes()
            .saturating_add(self.cold_ssd_bytes)
    }
}

/// Input specification for the 4-Corner Square Gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SquareGateInput {
    /// Feature or optimization identifier.
    pub feature_id: String,
    /// Speed corner: measured relative speedup (>= 1.0 means no regression).
    pub speed_ratio: f64,
    /// Accuracy corner: delta in primary eval metric (>= 0.0 means no regression).
    pub accuracy_delta: f64,
    /// Usage corner: operator/user adoption or ergonomic pass.
    pub usage_viable: bool,
    /// Hardware-Floor corner: available free OS RAM before enabling feature.
    pub free_os_ram_bytes: u64,
    /// `Black-Hole v7.1` 4-bucket KV memory footprint.
    pub kv_buckets: FourBucketKvBytes,
    /// `Black-Hole v7.1` stock/flow net token-byte balance (true = sustainable).
    pub stock_flow_sustainable: bool,
    /// `ACC` paired-CI switchable flag: true if feature is runtime-switchable with paired CI.
    pub opt_in_switchable: bool,
    /// `ACC` paired-CI evidence present.
    pub paired_ci_passed: bool,
    /// True if feature requires an external process/sidecar rather than in-process execution.
    pub requires_external_sidecar: bool,
}

/// Square Gate verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    DefaultOn,
    OptInSwitchable,
    ExternalSidecar,
    Reject,
}

/// Per-corner evaluation (`NBS-12` non-collapsing axes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CornerStatus {
    pub speed_ok: bool,
    pub accuracy_ok: bool,
    pub usage_ok: bool,
    pub hardware_floor_ok: bool,
}

/// Full Square Gate evaluation output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SquareGateReport {
    pub feature_id: String,
    pub verdict: Verdict,
    pub corners: CornerStatus,
    pub resident_ram_bytes: u64,
    pub total_kv_bytes: u64,
    pub reasons: Vec<String>,
}

/// Evaluates the 4-Corner Square Gate without collapsing independent axes (`NBS-12`).
pub fn evaluate_square_gate(input: &SquareGateInput) -> SquareGateReport {
    let mut reasons = Vec::new();

    let speed_ok = input.speed_ratio.is_finite() && input.speed_ratio >= 1.0;
    if !speed_ok {
        reasons.push("speed corner failed: speed_ratio < 1.0 or non-finite".to_string());
    }

    let accuracy_ok = input.accuracy_delta.is_finite() && input.accuracy_delta >= 0.0;
    if !accuracy_ok {
        reasons.push("accuracy corner failed: accuracy_delta < 0.0 or non-finite".to_string());
    }

    let usage_ok = input.usage_viable;
    if !usage_ok {
        reasons.push("usage corner failed: feature not usage_viable".to_string());
    }

    let remaining_ram = input
        .free_os_ram_bytes
        .saturating_sub(input.kv_buckets.resident_ram_bytes());
    let hardware_floor_ok =
        remaining_ram >= FLM05_MIN_FREE_OS_RAM_BYTES && input.stock_flow_sustainable;
    if remaining_ram < FLM05_MIN_FREE_OS_RAM_BYTES {
        reasons.push(format!(
            "hardware-floor corner failed (FLM-05): remaining OS RAM {} B < 1 GiB floor",
            remaining_ram
        ));
    }
    if !input.stock_flow_sustainable {
        reasons.push(
            "hardware-floor corner failed (Black-Hole v7.1): stock/flow unsustainable".to_string(),
        );
    }

    let all_corners_ok = speed_ok && accuracy_ok && usage_ok && hardware_floor_ok;

    let verdict = if !all_corners_ok {
        Verdict::Reject
    } else if input.requires_external_sidecar {
        reasons.push("routed to ExternalSidecar by isolation requirement".to_string());
        Verdict::ExternalSidecar
    } else if input.opt_in_switchable {
        if input.paired_ci_passed {
            Verdict::OptInSwitchable
        } else {
            reasons.push(
                "ACC paired-CI rule failed: opt_in_switchable requires paired_ci_passed"
                    .to_string(),
            );
            Verdict::Reject
        }
    } else {
        Verdict::DefaultOn
    };

    SquareGateReport {
        feature_id: input.feature_id.clone(),
        verdict,
        corners: CornerStatus {
            speed_ok,
            accuracy_ok,
            usage_ok,
            hardware_floor_ok,
        },
        resident_ram_bytes: input.kv_buckets.resident_ram_bytes(),
        total_kv_bytes: input.kv_buckets.total_bytes(),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> SquareGateInput {
        SquareGateInput {
            feature_id: "test-feat".to_string(),
            speed_ratio: 1.15,
            accuracy_delta: 0.01,
            usage_viable: true,
            free_os_ram_bytes: 4 * FLM05_MIN_FREE_OS_RAM_BYTES,
            kv_buckets: FourBucketKvBytes {
                weights_bytes: 512 * 1024 * 1024,
                ssm_linear_state_bytes: 32 * 1024 * 1024,
                hot_decode_kv_bytes: 64 * 1024 * 1024,
                cold_ssd_bytes: 256 * 1024 * 1024,
            },
            stock_flow_sustainable: true,
            opt_in_switchable: false,
            paired_ci_passed: true,
            requires_external_sidecar: false,
        }
    }

    #[test]
    fn default_on_when_all_four_corners_pass() {
        let rep = evaluate_square_gate(&base_input());
        assert_eq!(rep.verdict, Verdict::DefaultOn);
        assert!(
            rep.corners.speed_ok
                && rep.corners.accuracy_ok
                && rep.corners.usage_ok
                && rep.corners.hardware_floor_ok
        );
    }

    #[test]
    fn flm05_ram_floor_violation_rejects() {
        let mut inp = base_input();
        inp.free_os_ram_bytes = FLM05_MIN_FREE_OS_RAM_BYTES; // after subtracting resident_ram_bytes, < 1 GiB
        let rep = evaluate_square_gate(&inp);
        assert_eq!(rep.verdict, Verdict::Reject);
        assert!(!rep.corners.hardware_floor_ok);
    }

    #[test]
    fn acc_paired_ci_switchable_and_sidecar() {
        let mut inp = base_input();
        inp.opt_in_switchable = true;
        inp.paired_ci_passed = true;
        assert_eq!(evaluate_square_gate(&inp).verdict, Verdict::OptInSwitchable);

        inp.paired_ci_passed = false;
        assert_eq!(evaluate_square_gate(&inp).verdict, Verdict::Reject);

        inp.paired_ci_passed = true;
        inp.requires_external_sidecar = true;
        assert_eq!(evaluate_square_gate(&inp).verdict, Verdict::ExternalSidecar);
    }
}
