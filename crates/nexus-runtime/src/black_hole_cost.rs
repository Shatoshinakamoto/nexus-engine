// =============================================================================
// File: crates/nexus-runtime/src/black_hole_cost.rs
// Purpose: Pure, deterministic, zero-network analytical calculators matching
//          Black-Hole Whitepaper v5.0 (§2.14–§2.15) and `nexus-p2p-network`
//          `internal/rsmath`:
//            - Stock vs. flow dimensional separation (`GB` vs. `GB/day`) with
//              `P2PB1` default `32 B/chunk` AEAD framing, canonical origins,
//              epoch-bounded ledger growth, and `alpha_rep` (`k/t` lazy/eager).
//            - Log-space overflow-safe `RS(k, m)` permanent-loss `MTTDL`.
//            - Batch-amortized `I(B, T)` arithmetic intensity + roofline check.
// Security: CWE-20 (strict finite bounds, `deny_unknown_fields`), CWE-190
//           (log-space arithmetic), zero I/O or network calls.
// =============================================================================

//! Pure Black-Hole Whitepaper v5.0 stock/flow, `MTTDL`, and `I(B, T)` math.

use serde::{Deserialize, Serialize};

/// Default `P2PB1` AEAD chunk framing overhead (`12 B` nonce + `16 B` tag + `4 B` len).
pub const DEFAULT_P2PB1_OVERHEAD_BYTES: u32 = 32;
/// Default number of geo-diverse canonical origin seeders (`M_origin >= 2`).
pub const DEFAULT_ORIGIN_COPIES: u32 = 2;
/// Default chunk size in decimal MB (`4 MB`).
pub const DEFAULT_CHUNK_SIZE_MB: f64 = 4.0;
/// Maximum Reed-Solomon data or parity shard count accepted by `estimate_mttdl`.
pub const MAX_RS_SHARDS: u32 = 64;
/// Maximum planning horizon in days (100 years).
pub const MAX_HORIZON_DAYS: f64 = 36_500.0;

const DAYS_PER_YEAR: f64 = 365.25;
const MIN_MARGINAL_MTTDL_DAYS: f64 = 30.0;
const MIN_PASS_MTTDL_YEARS: f64 = 10.0;
const LN_F64_MAX_SAFE: f64 = 709.0;

fn default_origin_copies() -> u32 {
    DEFAULT_ORIGIN_COPIES
}

fn default_chunk_size_mb() -> f64 {
    DEFAULT_CHUNK_SIZE_MB
}

fn default_aead_overhead_bytes() -> u32 {
    DEFAULT_P2PB1_OVERHEAD_BYTES
}

#[inline]
pub(crate) fn finite_pos(v: f64) -> bool {
    v.is_finite() && v > 0.0
}

#[inline]
pub(crate) fn finite_non_neg(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

/// Request for dimensionally separated stock (`GB`) vs. flow (`GB/day`) accounting.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfCostRequest {
    pub model_size_gb: f64,
    pub peer_count: u32,
    pub data_shards: u32,
    pub parity_shards: u32,
    #[serde(default = "default_origin_copies")]
    pub origin_copies: u32,
    #[serde(default = "default_chunk_size_mb")]
    pub chunk_size_mb: f64,
    #[serde(default = "default_aead_overhead_bytes")]
    pub aead_overhead_bytes: u32,
    pub daily_churn_rate: f64,
    /// Optional explicit repair amplification factor (`alpha_rep`); if omitted,
    /// uses `data_shards / repair_batch_t` when `repair_batch_t` is set, else eager `data_shards`.
    #[serde(default)]
    pub repair_amplification_alpha: Option<f64>,
    /// Optional lazy-repair batch threshold `t` (`1 <= t <= parity_shards`).
    #[serde(default)]
    pub repair_batch_t: Option<u32>,
    pub heartbeat_bytes_per_peer_day: f64,
    pub ledger_growth_gb_per_peer_day: f64,
    pub epoch_days: f64,
    pub horizon_days: f64,
    pub global_index_gb: f64,
    #[serde(default)]
    pub daily_fetch_gb: f64,
    #[serde(default)]
    pub daily_delta_gb: f64,
}

/// Dimensionally sound stock (`GB`), flow (`GB/day`), and horizon cumulative (`GB`) output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfCostBudget {
    pub stock_unit: String,
    pub flow_unit: String,
    pub cumulative_unit: String,
    pub rs_network_gb: f64,
    pub origin_storage_gb: f64,
    pub aead_framing_gb: f64,
    pub merkle_tree_gb: f64,
    pub static_meta_gb: f64,
    pub bounded_ledger_gb: f64,
    pub stock_gb: f64,
    pub effective_repair_alpha: f64,
    pub daily_repair_gb: f64,
    pub daily_control_plane_gb: f64,
    pub daily_fetch_gb: f64,
    pub daily_delta_gb: f64,
    pub flow_gb_per_day: f64,
    pub horizon_days: f64,
    pub cumulative_net_gb: f64,
    pub monolithic_stock_gb: f64,
    pub is_net_stock_win: bool,
}

/// Computes dimensionally separated stock (`GB`) and flow (`GB/day`) budgets.
/// Never adds `GB` directly to `GB/day`; cumulative total is `stock_gb + horizon_days * flow_gb_per_day`.
pub fn estimate_stock_flow(req: &SelfCostRequest) -> Result<SelfCostBudget, String> {
    if !finite_pos(req.model_size_gb) || req.peer_count == 0 {
        return Err("model_size_gb must be finite > 0 and peer_count >= 1".into());
    }
    if req.data_shards == 0 || req.data_shards > MAX_RS_SHARDS || req.parity_shards > MAX_RS_SHARDS
    {
        return Err(format!(
            "data_shards must be in 1..={MAX_RS_SHARDS} and parity_shards in 0..={MAX_RS_SHARDS}"
        ));
    }
    if req.origin_copies > 1_000 {
        return Err("origin_copies must be <= 1000".into());
    }
    if !finite_pos(req.chunk_size_mb) || req.aead_overhead_bytes > 1_024 {
        return Err("chunk_size_mb must be finite > 0 and aead_overhead_bytes <= 1024".into());
    }
    if !finite_non_neg(req.daily_churn_rate) || req.daily_churn_rate > 1.0 {
        return Err("daily_churn_rate must be finite in [0.0, 1.0]".into());
    }
    if !finite_non_neg(req.heartbeat_bytes_per_peer_day)
        || !finite_non_neg(req.ledger_growth_gb_per_peer_day)
        || !finite_non_neg(req.epoch_days)
        || !finite_non_neg(req.horizon_days)
        || req.horizon_days > MAX_HORIZON_DAYS
        || !finite_non_neg(req.global_index_gb)
        || !finite_non_neg(req.daily_fetch_gb)
        || !finite_non_neg(req.daily_delta_gb)
    {
        return Err(
            "control, ledger, epoch, horizon (<= 36500d), index, fetch, and delta must be finite >= 0"
                .into(),
        );
    }

    let effective_repair_alpha = match (req.repair_amplification_alpha, req.repair_batch_t) {
        (Some(_), Some(_)) => {
            return Err(
                "specify either repair_amplification_alpha or repair_batch_t, not both".into(),
            );
        }
        (Some(alpha), None) => {
            if !finite_pos(alpha) {
                return Err("repair_amplification_alpha must be finite > 0".into());
            }
            alpha
        }
        (None, Some(t)) => {
            if t == 0
                || (req.parity_shards > 0 && t > req.parity_shards)
                || (req.parity_shards == 0 && t != 1)
            {
                return Err(
                    "repair_batch_t must be in 1..=parity_shards (or 1 when parity_shards == 0)"
                        .into(),
                );
            }
            f64::from(req.data_shards) / f64::from(t)
        }
        (None, None) => {
            if req.parity_shards == 0 {
                1.0
            } else {
                f64::from(req.data_shards)
            }
        }
    };

    let rs_ratio = f64::from(req.data_shards + req.parity_shards) / f64::from(req.data_shards);
    let rs_network_gb = req.model_size_gb * rs_ratio;
    let origin_storage_gb = f64::from(req.origin_copies) * req.model_size_gb;
    let chunks = ((rs_network_gb * 1e9) / (req.chunk_size_mb * 1e6))
        .ceil()
        .max(1.0);
    if !finite_pos(chunks) {
        return Err("computed chunk count overflowed finite bounds".into());
    }
    let aead_framing_gb = (chunks * f64::from(req.aead_overhead_bytes)) / 1e9;
    let merkle_tree_gb = (2.0 * chunks * 32.0) / 1e9;
    let static_meta_gb = aead_framing_gb + merkle_tree_gb + req.global_index_gb;
    let ledger_days = req.horizon_days.min(req.epoch_days);
    let bounded_ledger_gb =
        ledger_days * f64::from(req.peer_count) * req.ledger_growth_gb_per_peer_day;
    let stock_gb = rs_network_gb + origin_storage_gb + static_meta_gb + bounded_ledger_gb;

    let daily_repair_gb = effective_repair_alpha * req.daily_churn_rate * rs_network_gb;
    let daily_control_plane_gb =
        (f64::from(req.peer_count) * req.heartbeat_bytes_per_peer_day) / 1e9;
    let flow_gb_per_day =
        daily_repair_gb + daily_control_plane_gb + req.daily_fetch_gb + req.daily_delta_gb;
    let cumulative_net_gb = stock_gb + req.horizon_days * flow_gb_per_day;
    let monolithic_stock_gb = f64::from(req.peer_count) * req.model_size_gb;

    if !finite_non_neg(stock_gb)
        || !finite_non_neg(flow_gb_per_day)
        || !finite_non_neg(cumulative_net_gb)
        || !finite_non_neg(monolithic_stock_gb)
    {
        return Err("stock/flow computation overflowed finite bounds".into());
    }

    Ok(SelfCostBudget {
        stock_unit: "GB".to_string(),
        flow_unit: "GB/day".to_string(),
        cumulative_unit: "GB".to_string(),
        rs_network_gb,
        origin_storage_gb,
        aead_framing_gb,
        merkle_tree_gb,
        static_meta_gb,
        bounded_ledger_gb,
        stock_gb,
        effective_repair_alpha,
        daily_repair_gb,
        daily_control_plane_gb,
        daily_fetch_gb: req.daily_fetch_gb,
        daily_delta_gb: req.daily_delta_gb,
        flow_gb_per_day,
        horizon_days: req.horizon_days,
        cumulative_net_gb,
        monolithic_stock_gb,
        is_net_stock_win: stock_gb < monolithic_stock_gb,
    })
}

/// Request for log-space `RS(k, m)` independent permanent-loss `MTTDL`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MttdlRequest {
    pub data_shards: u32,
    pub parity_shards: u32,
    pub mttf_days: f64,
    pub mttr_days: f64,
    pub num_stripes: u64,
}

/// Log-space overflow-safe `MTTDL` estimate matching Whitepaper v5.0 §2.15.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MttdlResult {
    pub log10_stripe_mttdl_days: f64,
    pub log10_model_mttdl_days: f64,
    /// `None` when value exceeds IEEE 754 `f64` range (still represented exactly in log10).
    pub stripe_mttdl_days: Option<f64>,
    pub model_mttdl_days: Option<f64>,
    pub model_mttdl_years: Option<f64>,
    pub meets_year_floor: bool,
    pub verdict: String,
}

/// Estimates independent permanent-loss `MTTDL` for `RS(k, m)` in log space.
///
/// Formula:
/// `ln(MTTDL_stripe) = (m + 1) * ln(MTTF) - m * ln(MTTR) - ln(n) - ln(C(n - 1, m))`
/// `ln(MTTDL_model)  = ln(MTTDL_stripe) - ln(num_stripes)`
///
/// Correlated/common-mode outages are NOT modeled and still require `M_origin >= 2`.
pub fn estimate_mttdl(
    data_shards: u32,
    parity_shards: u32,
    mttf_days: f64,
    mttr_days: f64,
    num_stripes: u64,
) -> Result<MttdlResult, String> {
    if data_shards == 0
        || data_shards > MAX_RS_SHARDS
        || parity_shards == 0
        || parity_shards > MAX_RS_SHARDS
    {
        return Err(format!(
            "data_shards and parity_shards must be in 1..={MAX_RS_SHARDS}"
        ));
    }
    if !finite_pos(mttf_days) || !finite_pos(mttr_days) || num_stripes == 0 {
        return Err("mttf_days > 0, mttr_days > 0, and num_stripes >= 1 required".into());
    }

    let n = f64::from(data_shards + parity_shards);
    let m = f64::from(parity_shards);
    let mut ln_binom = 0.0_f64;
    for i in 1..=parity_shards {
        ln_binom += (n - f64::from(i)).ln() - f64::from(i).ln();
    }
    let ln_stripe = (m + 1.0) * mttf_days.ln() - m * mttr_days.ln() - n.ln() - ln_binom;
    let ln_model = ln_stripe - (num_stripes as f64).ln();
    if !ln_stripe.is_finite() || !ln_model.is_finite() {
        return Err("log-space MTTDL computation was not finite".into());
    }

    let ln_10 = 10.0_f64.ln();
    let log10_stripe = ln_stripe / ln_10;
    let log10_model = ln_model / ln_10;

    let stripe_mttdl_days = (ln_stripe < LN_F64_MAX_SAFE).then(|| ln_stripe.exp());
    let model_mttdl_days = (ln_model < LN_F64_MAX_SAFE).then(|| ln_model.exp());
    let ln_model_years = ln_model - DAYS_PER_YEAR.ln();
    let model_mttdl_years = (ln_model_years < LN_F64_MAX_SAFE).then(|| ln_model_years.exp());

    let ln_marginal_floor = MIN_MARGINAL_MTTDL_DAYS.ln();
    let ln_pass_floor = (MIN_PASS_MTTDL_YEARS * DAYS_PER_YEAR).ln();
    let meets_year_floor = ln_model >= ln_pass_floor;
    let verdict = if ln_model < ln_marginal_floor {
        "fail_catastrophic"
    } else if !meets_year_floor {
        "marginal"
    } else {
        "pass"
    };

    Ok(MttdlResult {
        log10_stripe_mttdl_days: log10_stripe,
        log10_model_mttdl_days: log10_model,
        stripe_mttdl_days,
        model_mttdl_days,
        model_mttdl_years,
        meets_year_floor,
        verdict: verdict.to_string(),
    })
}

/// Request for batch-amortized arithmetic intensity `I(B, T)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchKvIntensityRequest {
    pub active_params_b: f64,
    pub weight_bytes_per_param: f64,
    pub batch_size: u32,
    pub hot_kv_bytes_per_seq_gb: f64,
    #[serde(default)]
    pub peak_tflops: Option<f64>,
    #[serde(default)]
    pub mem_bw_gbps: Option<f64>,
    #[serde(default)]
    pub eta_arch: Option<f64>,
}

/// Roofline check output for `I(B, T)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RooflineCheck {
    pub intensity_flop_per_byte: f64,
    pub active_bytes_per_step_gb: f64,
    pub ridge_flop_per_byte: Option<f64>,
    pub effective_tflops: Option<f64>,
    pub est_tokens_per_sec: Option<f64>,
    pub bound: String,
}

/// Computes batch-amortized arithmetic intensity `I(B, T)` in `FLOP/byte`
/// including hot resident KV cache bytes (Whitepaper v5.0 §2.14).
pub fn batch_kv_intensity(
    active_params_b: f64,
    weight_bytes_per_param: f64,
    batch_size: u32,
    hot_kv_bytes_per_seq_gb: f64,
) -> Result<f64, String> {
    if !finite_pos(active_params_b)
        || !finite_pos(weight_bytes_per_param)
        || batch_size == 0
        || !finite_non_neg(hot_kv_bytes_per_seq_gb)
    {
        return Err(
            "invalid I(B,T) inputs: active_params_b > 0, weight_bytes_per_param > 0, batch_size >= 1, hot_kv_bytes_per_seq_gb >= 0"
                .into(),
        );
    }
    let weight_gb = active_params_b * weight_bytes_per_param;
    let total_bytes_gb = weight_gb + f64::from(batch_size) * hot_kv_bytes_per_seq_gb;
    if !finite_pos(total_bytes_gb) {
        return Err("computed active bytes overflowed finite bounds".into());
    }
    let intensity = (2.0 * f64::from(batch_size) * active_params_b) / total_bytes_gb;
    if !finite_pos(intensity) {
        return Err("computed arithmetic intensity was not finite".into());
    }
    Ok(intensity)
}

/// Computes `I(B, T)` and an optional roofline throughput ceiling check.
pub fn batch_kv_roofline(req: &BatchKvIntensityRequest) -> Result<RooflineCheck, String> {
    let intensity = batch_kv_intensity(
        req.active_params_b,
        req.weight_bytes_per_param,
        req.batch_size,
        req.hot_kv_bytes_per_seq_gb,
    )?;
    let active_bytes_per_step_gb = req.active_params_b * req.weight_bytes_per_param
        + f64::from(req.batch_size) * req.hot_kv_bytes_per_seq_gb;

    match (req.peak_tflops, req.mem_bw_gbps) {
        (None, None) => Ok(RooflineCheck {
            intensity_flop_per_byte: intensity,
            active_bytes_per_step_gb,
            ridge_flop_per_byte: None,
            effective_tflops: None,
            est_tokens_per_sec: None,
            bound: "unbounded_no_hw".to_string(),
        }),
        (Some(peak_tflops), Some(mem_bw_gbps)) => {
            if !finite_pos(peak_tflops) || !finite_pos(mem_bw_gbps) {
                return Err("peak_tflops and mem_bw_gbps must be finite > 0".into());
            }
            let eta = req.eta_arch.unwrap_or(1.0);
            if !finite_pos(eta) || eta > 1.0 {
                return Err("eta_arch must be finite in (0.0, 1.0]".into());
            }
            let ridge = (peak_tflops * 1_000.0) / mem_bw_gbps;
            let mem_bound_tflops = (intensity * mem_bw_gbps) / 1_000.0;
            let eff_tflops = eta * peak_tflops.min(mem_bound_tflops);
            let est_tokens_per_sec = (eff_tflops * 1_000.0) / (2.0 * req.active_params_b);
            if !finite_pos(ridge) || !finite_pos(eff_tflops) || !finite_pos(est_tokens_per_sec) {
                return Err("roofline computation overflowed finite bounds".into());
            }
            let bound = if intensity < ridge {
                "memory_bandwidth"
            } else {
                "compute"
            };
            Ok(RooflineCheck {
                intensity_flop_per_byte: intensity,
                active_bytes_per_step_gb,
                ridge_flop_per_byte: Some(ridge),
                effective_tflops: Some(eff_tflops),
                est_tokens_per_sec: Some(est_tokens_per_sec),
                bound: bound.to_string(),
            })
        }
        _ => Err("provide both peak_tflops and mem_bw_gbps, or neither".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_kv_intensity_and_roofline_match_whitepaper_v5() {
        let i_raw = batch_kv_intensity(4.4, 0.5, 1, 25.0).unwrap();
        assert!((0.30..=0.35).contains(&i_raw), "raw={i_raw}");

        let i_hot = batch_kv_intensity(4.4, 0.5, 1, 0.052).unwrap();
        assert!((3.85..=3.95).contains(&i_hot), "hot={i_hot}");

        let i_b16 = batch_kv_intensity(4.4, 0.5, 16, 0.052).unwrap();
        assert!((46.0..=47.0).contains(&i_b16), "b16={i_b16}");

        // RTX 4090: ~82.6 TFLOPS FP16, 1008 GB/s GDDR6X -> ~447.6 tok/s BW ceiling @ B=1 hot KV.
        let r = batch_kv_roofline(&BatchKvIntensityRequest {
            active_params_b: 4.4,
            weight_bytes_per_param: 0.5,
            batch_size: 1,
            hot_kv_bytes_per_seq_gb: 0.052,
            peak_tflops: Some(82.6),
            mem_bw_gbps: Some(1_008.0),
            eta_arch: None,
        })
        .unwrap();
        assert_eq!(r.bound, "memory_bandwidth");
        let tps = r.est_tokens_per_sec.unwrap();
        assert!((tps - 447.6).abs() < 0.5, "tps={tps}");

        // Compute-bound check at huge batch / low peak.
        let c = batch_kv_roofline(&BatchKvIntensityRequest {
            active_params_b: 4.4,
            weight_bytes_per_param: 0.5,
            batch_size: 16,
            hot_kv_bytes_per_seq_gb: 0.052,
            peak_tflops: Some(40.0),
            mem_bw_gbps: Some(1_008.0),
            eta_arch: Some(0.8),
        })
        .unwrap();
        assert_eq!(c.bound, "compute");

        assert!(batch_kv_intensity(0.0, 0.5, 1, 0.0).is_err());
        assert!(batch_kv_intensity(f64::NAN, 0.5, 1, 0.0).is_err());
        assert!(batch_kv_intensity(4.4, 0.5, 0, 0.0).is_err());
        assert!(batch_kv_intensity(4.4, 0.5, 1, -1.0).is_err());
    }

    #[test]
    fn estimate_mttdl_matches_whitepaper_and_avoids_overflow() {
        let bad = estimate_mttdl(8, 4, 20.0, 1.0, 1_000).unwrap();
        assert!(bad.model_mttdl_days.unwrap() < 1.0);
        assert!(!bad.meets_year_floor);
        assert_eq!(bad.verdict, "fail_catastrophic");

        let marginal = estimate_mttdl(8, 4, 20.0, 0.25, 1_000).unwrap();
        let my = marginal.model_mttdl_years.unwrap();
        assert!((0.50..=0.65).contains(&my), "my={my}");
        assert_eq!(marginal.verdict, "marginal");

        let good = estimate_mttdl(8, 4, 180.0, 1.0, 1_000).unwrap();
        let gy = good.model_mttdl_years.unwrap();
        assert!((125.0..=136.0).contains(&gy), "gy={gy}");
        assert!(good.meets_year_floor);
        assert_eq!(good.verdict, "pass");

        // Astronomical durability would overflow direct Pow(), but stays exact in log space.
        let huge = estimate_mttdl(32, 32, 10_000.0, 0.001, 1_000_000).unwrap();
        assert!(huge.log10_model_mttdl_days.is_finite());
        assert!(huge.log10_model_mttdl_days > 200.0);
        assert!(huge.meets_year_floor);
        assert_eq!(huge.verdict, "pass");

        assert!(estimate_mttdl(0, 4, 180.0, 1.0, 10).is_err());
        assert!(estimate_mttdl(8, 0, 180.0, 1.0, 10).is_err());
        assert!(estimate_mttdl(8, 65, 180.0, 1.0, 10).is_err());
        assert!(estimate_mttdl(8, 4, f64::INFINITY, 1.0, 10).is_err());
        assert!(estimate_mttdl(8, 4, 180.0, 0.0, 10).is_err());
        assert!(estimate_mttdl(8, 4, 180.0, 1.0, 0).is_err());
    }

    #[test]
    fn stock_flow_separates_units_and_defaults_p2pb1_and_origins() {
        let base = SelfCostRequest {
            model_size_gb: 510.0,
            peer_count: 1_000,
            data_shards: 8,
            parity_shards: 4,
            origin_copies: 2,
            chunk_size_mb: 4.0,
            aead_overhead_bytes: 32,
            daily_churn_rate: 0.05,
            repair_amplification_alpha: None,
            repair_batch_t: Some(2),
            heartbeat_bytes_per_peer_day: 1_500.0,
            ledger_growth_gb_per_peer_day: 0.0001,
            epoch_days: 30.0,
            horizon_days: 365.0,
            global_index_gb: 106.0,
            daily_fetch_gb: 0.0,
            daily_delta_gb: 0.0,
        };
        let sf = estimate_stock_flow(&base).unwrap();
        assert_eq!(sf.stock_unit, "GB");
        assert_eq!(sf.flow_unit, "GB/day");
        assert_eq!(sf.cumulative_unit, "GB");
        assert_eq!(sf.origin_storage_gb, 1_020.0);
        assert_eq!(sf.effective_repair_alpha, 4.0);
        assert!((sf.daily_repair_gb - 153.0).abs() < 1e-6);
        assert!(sf.bounded_ledger_gb <= 3.01);
        assert!(sf.is_net_stock_win);
        assert!((sf.cumulative_net_gb - (sf.stock_gb + 365.0 * sf.flow_gb_per_day)).abs() < 1e-9);

        // Eager default alpha = k = 8 when neither alpha nor repair_batch_t is set.
        let mut eager = base.clone();
        eager.repair_batch_t = None;
        let sf_eager = estimate_stock_flow(&eager).unwrap();
        assert_eq!(sf_eager.effective_repair_alpha, 8.0);
        assert!((sf_eager.daily_repair_gb - 306.0).abs() < 1e-6);

        // Reject ambiguous repair alpha + batch_t and bad inputs.
        let mut ambig = base.clone();
        ambig.repair_amplification_alpha = Some(4.0);
        assert!(estimate_stock_flow(&ambig).is_err());

        let mut bad_churn = base;
        bad_churn.daily_churn_rate = 1.5;
        assert!(estimate_stock_flow(&bad_churn).is_err());

        // Serde defaults fill P2PB1 32 B/chunk and 2 origins.
        let json_req = r#"{
            "model_size_gb": 510.0,
            "peer_count": 1000,
            "data_shards": 8,
            "parity_shards": 4,
            "daily_churn_rate": 0.05,
            "heartbeat_bytes_per_peer_day": 1500.0,
            "ledger_growth_gb_per_peer_day": 0.0001,
            "epoch_days": 30.0,
            "horizon_days": 30.0,
            "global_index_gb": 106.0
        }"#;
        let parsed: SelfCostRequest = serde_json::from_str(json_req).unwrap();
        assert_eq!(parsed.origin_copies, 2);
        assert_eq!(parsed.aead_overhead_bytes, 32);
        assert_eq!(parsed.chunk_size_mb, 4.0);
    }
}
