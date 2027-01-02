// =============================================================================
// File: crates/nexus-runtime/src/fair_econ.rs
// Purpose: Pure, deterministic, zero-network fair-corridor & anti-greed checks
//          matching `nexus-router` (`NXR-18`), `nexus-p2p-network` `fair_econ.go`,
//          and Black-Hole Whitepaper v6.0 (§2.18):
//            - `compute_unit_cost_per_1m`: honest electricity + capex + PUE +
//              egress + SSD wear + metadata cost per 1M tokens.
//            - `check_economic_corridor`: `fee_bps <= 1500`, `host_net >= 1.15x`,
//              `price <= 1.50x`, `overage_pct <= 115%`, `always_free_core`,
//              `refundable_unused_deposit`, and `soft_throttle_on_quota`.
//            - `compute_concentration_hhi`: normalized HHI (`<0.15` competitive,
//              `0.15..0.25` moderate, `>=0.25` or `max_share > 0.33` critical).
// Security: CWE-20 (strict finite bounds, `deny_unknown_fields`), CWE-400
//           (capped share vector length), zero I/O or network calls.
// =============================================================================

//! Pure Black-Hole Whitepaper v6.0 fair-corridor economics and `HHI` checks.

use serde::{Deserialize, Serialize};

use crate::black_hole_cost::{finite_non_neg, finite_pos};

/// Maximum allowed protocol take-rate in basis points (`15%`).
pub const MAX_FEE_BPS: u32 = 1_500;
/// Basis-point denominator (`100%`).
pub const BPS_DENOM: u32 = 10_000;
/// Minimum host net margin multiplier over unit cost (`1.15x`).
pub const MIN_HOST_NET_MULT: f64 = 1.15;
/// Maximum consumer price multiplier over unit cost (`1.50x`).
pub const MAX_PRICE_MULT: f64 = 1.50;
/// Maximum allowed overage rate percentage of base rate (`115%`).
pub const MAX_OVERAGE_PCT: f64 = 115.0;
/// Maximum operator entries accepted by [`compute_concentration_hhi`] (`CWE-400`).
pub const MAX_HHI_OPERATORS: usize = 10_000;

const FP_EPS: f64 = 1e-12;

/// Inputs for honest full-stack unit cost per `1M` output tokens (`$/1M tok`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitCostRequest {
    pub capex_usd: f64,
    pub lifespan_hours: f64,
    pub total_watts: f64,
    pub pue: f64,
    pub elec_usd_per_kwh: f64,
    pub tokens_per_sec: f64,
    pub utilization: f64,
    #[serde(default)]
    pub egress_gb_per_1m: f64,
    #[serde(default)]
    pub egress_usd_per_gb: f64,
    #[serde(default)]
    pub wear_usd_per_1m: f64,
    #[serde(default)]
    pub meta_usd_per_1m: f64,
}

/// Computes true full-stack unit cost per `1M` output tokens (`$/1M tok`).
pub fn compute_unit_cost_per_1m(req: &UnitCostRequest) -> Result<f64, String> {
    if !finite_non_neg(req.capex_usd)
        || !finite_pos(req.lifespan_hours)
        || !finite_non_neg(req.total_watts)
        || !finite_non_neg(req.elec_usd_per_kwh)
    {
        return Err("invalid hardware/power inputs".into());
    }
    if !req.pue.is_finite() || req.pue < 1.0 || req.pue > 5.0 {
        return Err("pue must be finite in [1.0, 5.0]".into());
    }
    if !finite_pos(req.tokens_per_sec)
        || !req.utilization.is_finite()
        || req.utilization < 0.01
        || req.utilization > 1.0
    {
        return Err("tokens_per_sec > 0 and utilization in [0.01, 1.0] required".into());
    }
    if !finite_non_neg(req.egress_gb_per_1m)
        || !finite_non_neg(req.egress_usd_per_gb)
        || !finite_non_neg(req.wear_usd_per_1m)
        || !finite_non_neg(req.meta_usd_per_1m)
    {
        return Err("egress/wear/meta values must be finite >= 0".into());
    }
    let node_hours = 1e6 / (3_600.0 * req.tokens_per_sec * req.utilization);
    let hourly = (req.capex_usd / req.lifespan_hours)
        + req.pue * (req.total_watts / 1_000.0) * req.elec_usd_per_kwh;
    let total = node_hours * hourly
        + req.egress_gb_per_1m * req.egress_usd_per_gb
        + req.wear_usd_per_1m
        + req.meta_usd_per_1m;
    if !finite_non_neg(total) {
        return Err("unit cost overflowed finite bounds".into());
    }
    Ok(total)
}

/// Inputs for two-sided Anti-Greed & Anti-Bankruptcy corridor validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicCorridorRequest {
    pub unit_cost_usd_per_1m: f64,
    pub price_usd_per_1m: f64,
    pub fee_bps: u32,
    pub overage_pct: f64,
    pub always_free_core: bool,
    pub refundable_unused_deposit: bool,
    pub soft_throttle_on_quota: bool,
}

/// Corridor evaluation outcome (Whitepaper v6.0 §2.18).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EconomicCorridorResult {
    pub host_net_usd_per_1m: f64,
    pub price_to_unit_ratio: f64,
    pub fee_bps: u32,
    pub overage_pct: f64,
    pub in_viable_corridor: bool,
    pub violations: Vec<String>,
}

/// Checks whether pricing, fees, overage, and user rights stay inside the viable corridor.
pub fn check_economic_corridor(
    req: &EconomicCorridorRequest,
) -> Result<EconomicCorridorResult, String> {
    if !finite_pos(req.unit_cost_usd_per_1m) || !finite_non_neg(req.price_usd_per_1m) {
        return Err("unit_cost_usd_per_1m > 0 and price_usd_per_1m >= 0 required".into());
    }
    if req.fee_bps > BPS_DENOM {
        return Err(format!("fee_bps must be in 0..={BPS_DENOM}"));
    }
    if !finite_non_neg(req.overage_pct) {
        return Err("overage_pct must be finite >= 0".into());
    }
    let take_rate = f64::from(req.fee_bps) / f64::from(BPS_DENOM);
    let host_net = req.price_usd_per_1m * (1.0 - take_rate);
    let ratio = req.price_usd_per_1m / req.unit_cost_usd_per_1m;
    if !finite_non_neg(host_net) || !finite_non_neg(ratio) {
        return Err("corridor calculation overflowed finite bounds".into());
    }

    let mut violations = Vec::new();
    if !req.always_free_core {
        violations.push("always_free_core_missing".to_string());
    }
    if host_net + FP_EPS < req.unit_cost_usd_per_1m * MIN_HOST_NET_MULT {
        violations.push("provider_bankruptcy_risk".to_string());
    }
    if req.price_usd_per_1m > req.unit_cost_usd_per_1m * MAX_PRICE_MULT + FP_EPS {
        violations.push("greed_price_ceiling".to_string());
    }
    if req.fee_bps > MAX_FEE_BPS {
        violations.push("greedy_take_rate".to_string());
    }
    if req.overage_pct > MAX_OVERAGE_PCT + FP_EPS {
        violations.push("overage_gouging".to_string());
    }
    if !req.refundable_unused_deposit {
        violations.push("non_refundable_breakage".to_string());
    }
    if !req.soft_throttle_on_quota {
        violations.push("hard_cliff_lockout".to_string());
    }

    Ok(EconomicCorridorResult {
        host_net_usd_per_1m: host_net,
        price_to_unit_ratio: ratio,
        fee_bps: req.fee_bps,
        overage_pct: req.overage_pct,
        in_viable_corridor: violations.is_empty(),
        violations,
    })
}

/// Normalized Herfindahl-Hirschman Index concentration result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConcentrationResult {
    pub hhi: f64,
    pub max_share: f64,
    pub operator_count: usize,
    pub status: String,
}

/// Computes normalized `HHI` and classifies concentration:
/// - `< 0.15` (and `max_share <= 0.33`): `"competitive"`
/// - `0.15..0.25` (and `max_share <= 0.33`): `"moderate_concentration"`
/// - `>= 0.25` or `max_share > 0.33`: `"critical_concentration"`
pub fn compute_concentration_hhi(shares: &[f64]) -> Result<ConcentrationResult, String> {
    if shares.is_empty() || shares.len() > MAX_HHI_OPERATORS {
        return Err(format!("shares count must be in 1..={MAX_HHI_OPERATORS}"));
    }
    let mut total = 0.0_f64;
    for &s in shares {
        if !finite_non_neg(s) {
            return Err("every share must be finite >= 0".into());
        }
        total += s;
    }
    if !finite_pos(total) {
        return Err("total share sum must be finite > 0".into());
    }
    let mut hhi = 0.0_f64;
    let mut max_share = 0.0_f64;
    for &s in shares {
        let norm = s / total;
        hhi += norm * norm;
        if norm > max_share {
            max_share = norm;
        }
    }
    if !hhi.is_finite() || !max_share.is_finite() {
        return Err("concentration calculation overflowed finite bounds".into());
    }
    let status = if hhi >= 0.25 || max_share > 0.33 {
        "critical_concentration"
    } else if hhi >= 0.15 {
        "moderate_concentration"
    } else {
        "competitive"
    };
    Ok(ConcentrationResult {
        hhi,
        max_share,
        operator_count: shares.len(),
        status: status.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_cost_matches_rtx4090_and_h200_whitepaper_benchmarks() {
        let rtx4090_home = compute_unit_cost_per_1m(&UnitCostRequest {
            capex_usd: 0.0,
            lifespan_hours: 26_280.0,
            total_watts: 400.0,
            pue: 1.0,
            elec_usd_per_kwh: 0.15,
            tokens_per_sec: 100.0,
            utilization: 1.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .unwrap();
        assert!(
            (rtx4090_home - (1.0 / 6.0)).abs() < 1e-4,
            "4090={rtx4090_home}"
        );

        let rtx4090_b16_full = compute_unit_cost_per_1m(&UnitCostRequest {
            capex_usd: 1_600.0,
            lifespan_hours: 26_280.0,
            total_watts: 400.0,
            pue: 1.0,
            elec_usd_per_kwh: 0.15,
            tokens_per_sec: 800.0,
            utilization: 0.75,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .unwrap();
        assert!(
            (0.055..=0.057).contains(&rtx4090_b16_full),
            "b16={rtx4090_b16_full}"
        );

        let h200_colo = compute_unit_cost_per_1m(&UnitCostRequest {
            capex_usd: 2.0,
            lifespan_hours: 1.0,
            total_watts: 0.0,
            pue: 1.0,
            elec_usd_per_kwh: 0.0,
            tokens_per_sec: 2_000.0,
            utilization: 1.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .unwrap();
        assert!((h200_colo - (1.0 / 3.6)).abs() < 1e-4, "h200={h200_colo}");

        assert!(compute_unit_cost_per_1m(&UnitCostRequest {
            capex_usd: 0.0,
            lifespan_hours: 100.0,
            total_watts: 400.0,
            pue: 0.9,
            elec_usd_per_kwh: 0.15,
            tokens_per_sec: 100.0,
            utilization: 1.0,
            egress_gb_per_1m: 0.0,
            egress_usd_per_gb: 0.0,
            wear_usd_per_1m: 0.0,
            meta_usd_per_1m: 0.0,
        })
        .is_err());
    }

    #[test]
    fn economic_corridor_enforces_all_seven_invariants() {
        let ok = check_economic_corridor(&EconomicCorridorRequest {
            unit_cost_usd_per_1m: 0.25,
            price_usd_per_1m: 0.35,
            fee_bps: 500,
            overage_pct: 100.0,
            always_free_core: true,
            refundable_unused_deposit: true,
            soft_throttle_on_quota: true,
        })
        .unwrap();
        assert!(ok.in_viable_corridor);
        assert!(ok.violations.is_empty());

        // Exact boundary checks pass (1500 bps, 115% overage, 1.15x host_net, 1.50x price).
        let boundary = check_economic_corridor(&EconomicCorridorRequest {
            unit_cost_usd_per_1m: 0.20,
            price_usd_per_1m: 0.30,
            fee_bps: 1_500,
            overage_pct: 115.0,
            always_free_core: true,
            refundable_unused_deposit: true,
            soft_throttle_on_quota: true,
        })
        .unwrap();
        assert!(boundary.in_viable_corridor, "v={:?}", boundary.violations);

        let bad = check_economic_corridor(&EconomicCorridorRequest {
            unit_cost_usd_per_1m: 0.25,
            price_usd_per_1m: 5.0,
            fee_bps: 5_000,
            overage_pct: 300.0,
            always_free_core: false,
            refundable_unused_deposit: false,
            soft_throttle_on_quota: false,
        })
        .unwrap();
        assert!(!bad.in_viable_corridor);
        assert_eq!(bad.violations.len(), 6);
        assert!(bad
            .violations
            .iter()
            .any(|v| v == "always_free_core_missing"));
        assert!(bad.violations.iter().any(|v| v == "greed_price_ceiling"));
        assert!(bad.violations.iter().any(|v| v == "greedy_take_rate"));
        assert!(bad.violations.iter().any(|v| v == "overage_gouging"));
        assert!(bad
            .violations
            .iter()
            .any(|v| v == "non_refundable_breakage"));
        assert!(bad.violations.iter().any(|v| v == "hard_cliff_lockout"));

        let bankrupt = check_economic_corridor(&EconomicCorridorRequest {
            unit_cost_usd_per_1m: 0.25,
            price_usd_per_1m: 0.35,
            fee_bps: 5_000,
            overage_pct: 100.0,
            always_free_core: true,
            refundable_unused_deposit: true,
            soft_throttle_on_quota: true,
        })
        .unwrap();
        assert!(bankrupt
            .violations
            .iter()
            .any(|v| v == "provider_bankruptcy_risk"));
        assert!(bankrupt.violations.iter().any(|v| v == "greedy_take_rate"));

        assert!(check_economic_corridor(&EconomicCorridorRequest {
            unit_cost_usd_per_1m: 0.0,
            price_usd_per_1m: 0.3,
            fee_bps: 500,
            overage_pct: 100.0,
            always_free_core: true,
            refundable_unused_deposit: true,
            soft_throttle_on_quota: true,
        })
        .is_err());
        assert!(check_economic_corridor(&EconomicCorridorRequest {
            unit_cost_usd_per_1m: 0.25,
            price_usd_per_1m: 0.3,
            fee_bps: 10_001,
            overage_pct: 100.0,
            always_free_core: true,
            refundable_unused_deposit: true,
            soft_throttle_on_quota: true,
        })
        .is_err());
    }

    #[test]
    fn concentration_hhi_classifies_all_three_bands() {
        let comp = compute_concentration_hhi(&[10.0; 10]).unwrap();
        assert!((comp.hhi - 0.10).abs() < 1e-9);
        assert_eq!(comp.status, "competitive");

        let mod_c = compute_concentration_hhi(&[20.0; 5]).unwrap();
        assert!((mod_c.hhi - 0.20).abs() < 1e-9);
        assert_eq!(mod_c.status, "moderate_concentration");

        let crit = compute_concentration_hhi(&[60.0, 10.0, 10.0, 10.0, 10.0]).unwrap();
        assert!((crit.hhi - 0.40).abs() < 1e-9);
        assert_eq!(crit.status, "critical_concentration");

        // Four equal hubs => HHI == 0.25 => critical.
        let four = compute_concentration_hhi(&[1.0, 1.0, 1.0, 1.0]).unwrap();
        assert!((four.hhi - 0.25).abs() < 1e-9);
        assert_eq!(four.status, "critical_concentration");

        // Low HHI? Wait: single dominant share > 0.33 forces critical even if HHI < 0.25.
        let mut shares = vec![34.0];
        shares.extend(std::iter::repeat_n(1.0, 66));
        let whale = compute_concentration_hhi(&shares).unwrap();
        assert!(whale.hhi < 0.15, "hhi={}", whale.hhi);
        assert_eq!(whale.status, "critical_concentration");

        assert!(compute_concentration_hhi(&[]).is_err());
        assert!(compute_concentration_hhi(&[0.0, 0.0]).is_err());
        assert!(compute_concentration_hhi(&[1.0, -1.0]).is_err());
        assert!(compute_concentration_hhi(&[f64::NAN]).is_err());
    }
}
