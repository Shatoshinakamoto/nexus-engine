// =============================================================================
// Security references in this file: CWE-20, CWE-1284, NIST SI-7 (cited in the comments below).
//
// fit_recommend.rs — predict-then-confirm model recommendation (RTM-3, arena AR-19)
// =============================================================================
//
// Purpose: "Auto" should pick which model to run from three knobs (Quality, Speed, Memory)
//          without pretending a prediction is a measurement (RTM-D1). This module:
//
//   1. Learns the machine's efficiency `eta = measured decode tok/s / roofline tok/s`
//      (roofline = memory bandwidth / weight bytes read per token) from measured fit cards,
//      as a Gaussian posterior on ln(eta) per (machine, architecture, main dtype), pooled
//      to (machine) and then to a wide prior when a group has no runs.
//   2. Predicts each candidate's decode speed with an interval and P(speed >= floor).
//      A candidate is "eligible" when it fits RAM and P >= 0.9.
//   3. Ranks eligible candidates by Euclidean distance to the user's knob target in
//      normalised (quality, log speed, memory headroom) space and shortlists the top 3
//      for a short real run.
//   4. AR-19 (arena ch.52): the confirmation is a frozen transaction. The nominee and the
//      baseline are written to a plan whose SHA-256 is fixed BEFORE any confirmation run;
//      confirmation cards must be new (disjoint card hashes from the discovery cards), must
//      all be present (fixed count, no peeking or early stop), and the nominee is promoted
//      only if it beats the baseline by the margin in the median paired ratio and is never
//      slower than the allowed slowdown in any pair. Otherwise the baseline is kept.
//
// Inputs:  fit cards (`fit_card.rs`, already verified by the caller), knob values, a floor.
// Outputs: `Prediction`s, a shortlist, a `FrozenPlan`, a `ConfirmDecision`.
//
// Security controls:
//   - CWE-20 / CWE-1284: every numeric input range-checked; non-finite values refused;
//     bounded counts (at most 256 candidates, 1,024 observations, 64 confirmation pairs).
//   - NIST SI-7 / AU-10: plan hash computed over canonical JSON before confirmation; the
//     confirm step refuses a plan whose hash does not match, reused discovery cards, or an
//     incomplete set (the arena "no peeking" rule).
//   - RTM-D1: predictions carry an interval and are never written into measured cards.
//   - Fail safe: any refusal keeps the baseline (the current default), never the nominee.
//
// Dependencies: serde, serde_json, sha2, hex (already in the crate); `nxu::canonical`.
// Removal: delete this file, its `pub mod` line in lib.rs and the `--recommend` /
//          `--confirm` branches of nexus-fit.
// =============================================================================

use crate::fit_card::{MachineCard, MeasuredCard, ModelCard};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Prior on ln(eta): centre 0.45 (between the cloud's 0.21 and the PC's 0.75), sd 0.75 in
/// log space (covers 0.10..2.0 at two sigma).
pub const PRIOR_MEAN_LN: f64 = -0.798_507_696; // ln(0.45)
pub const PRIOR_SD_LN: f64 = 0.75;
/// Run-to-run noise of one measured card in log space (single cloud runs vary ~ +-15 %).
pub const OBS_SD_LN: f64 = 0.15;
/// Extra spread when only machine-level (not architecture-level) runs exist.
pub const POOL_SD_LN: f64 = 0.25;
/// Probability required for "fast enough".
pub const P_REQUIRED: f64 = 0.9;
/// Most candidates, observations and confirmation pairs accepted.
pub const MAX_CANDIDATES: usize = 256;
pub const MAX_OBS: usize = 1024;
pub const MAX_PAIRS: usize = 64;

/// The user's three knobs, each 0..=1 (how much they want it).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Knobs {
    pub quality: f64,
    pub speed: f64,
    pub memory: f64,
}

impl Knobs {
    fn valid(&self) -> bool {
        [self.quality, self.speed, self.memory]
            .iter()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
    }
}

/// Gaussian posterior on ln(eta).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EtaPosterior {
    pub mean_ln: f64,
    pub sd_ln: f64,
    /// Runs that informed it (0 = prior only).
    pub n: usize,
    /// `group` (machine+arch+dtype), `machine` (pooled) or `prior`.
    pub level: String,
}

/// One observed efficiency.
#[derive(Debug, Clone, PartialEq)]
pub struct EtaObservation {
    pub machine_id: String,
    pub architecture: String,
    pub dtype: String,
    pub ln_eta: f64,
}

/// Main weight dtype of a model card (largest byte share).
pub fn main_dtype(m: &ModelCard) -> String {
    m.dtype_bytes
        .iter()
        .max_by_key(|(_, b)| **b)
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| "unknown".into())
}

/// Roofline decode speed (tok/s) of `model` on `machine`: bandwidth / bytes read per token.
pub fn roofline_tok_s(machine: &MachineCard, model: &ModelCard) -> Option<f64> {
    let bw = machine.mem_bandwidth_mb_s? as f64 * 1e6;
    let bytes = model.active_bytes_per_token as f64;
    (bw > 0.0 && bytes > 0.0).then(|| bw / bytes)
}

/// Builds an observation from a measured card and the machine/model cards it names.
/// Returns `None` when the cards do not link up or the run is unusable.
pub fn observe(
    machine: &MachineCard,
    model: &ModelCard,
    run: &MeasuredCard,
) -> Option<EtaObservation> {
    if run.machine_id != machine.machine_id || run.model_sha256 != model.model_sha256 {
        return None;
    }
    let measured = run.median_decode_milli_tok_s()? as f64 / 1000.0;
    let roof = roofline_tok_s(machine, model)?;
    let eta = measured / roof;
    (eta.is_finite() && eta > 0.0).then(|| EtaObservation {
        machine_id: machine.machine_id.clone(),
        architecture: model.architecture.clone(),
        dtype: main_dtype(model),
        ln_eta: eta.ln(),
    })
}

/// Conjugate Normal update of a prior N(m0, s0^2) with `xs` observed at noise `OBS_SD_LN`.
fn update(m0: f64, s0: f64, xs: &[f64]) -> (f64, f64) {
    let prec0 = 1.0 / (s0 * s0);
    let prec_obs = xs.len() as f64 / (OBS_SD_LN * OBS_SD_LN);
    let mean_obs = if xs.is_empty() {
        0.0
    } else {
        xs.iter().sum::<f64>() / xs.len() as f64
    };
    let prec = prec0 + prec_obs;
    (
        (m0 * prec0 + mean_obs * prec_obs) / prec,
        (1.0 / prec).sqrt(),
    )
}

/// Posterior for (machine, architecture, dtype) from `obs`: group-level when the group has
/// runs; else machine-level runs with extra pooling spread; else the prior.
pub fn posterior(
    obs: &[EtaObservation],
    machine_id: &str,
    arch: &str,
    dtype: &str,
) -> EtaPosterior {
    let obs = &obs[..obs.len().min(MAX_OBS)];
    let group: Vec<f64> = obs
        .iter()
        .filter(|o| o.machine_id == machine_id && o.architecture == arch && o.dtype == dtype)
        .map(|o| o.ln_eta)
        .collect();
    if !group.is_empty() {
        // Start from the machine-level posterior so other architectures still inform the centre.
        let machine: Vec<f64> = obs
            .iter()
            .filter(|o| o.machine_id == machine_id)
            .map(|o| o.ln_eta)
            .collect();
        let (m1, s1) = update(PRIOR_MEAN_LN, PRIOR_SD_LN, &machine);
        let (m, s) = update(m1, (s1 * s1 + POOL_SD_LN * POOL_SD_LN).sqrt(), &group);
        return EtaPosterior {
            mean_ln: m,
            sd_ln: s,
            n: group.len(),
            level: "group".into(),
        };
    }
    let machine: Vec<f64> = obs
        .iter()
        .filter(|o| o.machine_id == machine_id)
        .map(|o| o.ln_eta)
        .collect();
    if !machine.is_empty() {
        let (m, s) = update(PRIOR_MEAN_LN, PRIOR_SD_LN, &machine);
        return EtaPosterior {
            mean_ln: m,
            sd_ln: (s * s + POOL_SD_LN * POOL_SD_LN).sqrt(),
            n: machine.len(),
            level: "machine".into(),
        };
    }
    EtaPosterior {
        mean_ln: PRIOR_MEAN_LN,
        sd_ln: PRIOR_SD_LN,
        n: 0,
        level: "prior".into(),
    }
}

/// Standard normal CDF (Abramowitz-Stegun 7.1.26 erf, |error| < 1.5e-7).
pub fn phi(x: f64) -> f64 {
    let z = x.abs() / std::f64::consts::SQRT_2;
    let t = 1.0 / (1.0 + 0.327_591_1 * z);
    let y = 1.0
        - (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t
            * (-z * z).exp();
    if x >= 0.0 {
        0.5 * (1.0 + y)
    } else {
        0.5 * (1.0 - y)
    }
}

/// A prediction for one candidate. Predicted, never measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Prediction {
    pub model_sha256: String,
    pub architecture: String,
    pub params: u64,
    pub resident_bytes: u64,
    pub fits_ram: bool,
    pub roofline_tok_s: f64,
    /// Median predicted decode speed and an 80 % interval.
    pub tok_s: f64,
    pub tok_s_p10: f64,
    pub tok_s_p90: f64,
    /// P(decode speed >= floor).
    pub p_fast_enough: f64,
    pub eligible: bool,
    pub eta: EtaPosterior,
    /// Distance to the knob target (smaller = better); `None` when not eligible.
    pub distance: Option<f64>,
}

/// Predicts every candidate and ranks the eligible ones. Errors are fixed strings.
///
/// `ram_bytes` is what the user lets models use; `floor_tok_s` the slowest acceptable speed.
pub fn recommend(
    machine: &MachineCard,
    candidates: &[ModelCard],
    obs: &[EtaObservation],
    knobs: Knobs,
    floor_tok_s: f64,
    ram_bytes: u64,
) -> Result<Vec<Prediction>, &'static str> {
    if candidates.is_empty() || candidates.len() > MAX_CANDIDATES {
        return Err("candidates-count");
    }
    if !knobs.valid()
        || !(floor_tok_s.is_finite() && floor_tok_s > 0.0 && floor_tok_s < 1e6)
        || ram_bytes == 0
    {
        return Err("knobs-or-floor-invalid");
    }
    machine
        .mem_bandwidth_mb_s
        .ok_or("machine-card-has-no-bandwidth")?;
    // Normalisation ranges over the candidate set (log params as the quality proxy until an
    // eval score exists; log speed; memory headroom fraction).
    let lq: Vec<f64> = candidates
        .iter()
        .map(|c| (c.params.max(1) as f64).ln())
        .collect();
    let (qmin, qmax) = (
        lq.iter().cloned().fold(f64::MAX, f64::min),
        lq.iter().cloned().fold(f64::MIN, f64::max),
    );
    let mut out = Vec::with_capacity(candidates.len());
    for (i, c) in candidates.iter().enumerate() {
        let roof = roofline_tok_s(machine, c).unwrap_or(0.0);
        let post = posterior(obs, &machine.machine_id, &c.architecture, &main_dtype(c));
        let sd = (post.sd_ln * post.sd_ln + OBS_SD_LN * OBS_SD_LN).sqrt();
        let mu = if roof > 0.0 {
            roof.ln() + post.mean_ln
        } else {
            f64::NEG_INFINITY
        };
        let tok = mu.exp();
        // 80 % interval: +-1.2816 sd.
        let (p10, p90) = ((mu - 1.2816 * sd).exp(), (mu + 1.2816 * sd).exp());
        let p_fast = if roof > 0.0 {
            1.0 - phi((floor_tok_s.ln() - mu) / sd)
        } else {
            0.0
        };
        let fits = c.resident_bytes <= ram_bytes;
        let eligible = fits && p_fast >= P_REQUIRED;
        out.push(Prediction {
            model_sha256: c.model_sha256.clone(),
            architecture: c.architecture.clone(),
            params: c.params,
            resident_bytes: c.resident_bytes,
            fits_ram: fits,
            roofline_tok_s: round3(roof),
            tok_s: round3(tok),
            tok_s_p10: round3(p10),
            tok_s_p90: round3(p90),
            p_fast_enough: round3(p_fast),
            eligible,
            eta: post,
            distance: None,
        });
        let _ = i;
    }
    // Speed axis normalised over eligible predictions only.
    let ls: Vec<f64> = out
        .iter()
        .filter(|p| p.eligible)
        .map(|p| p.tok_s.max(1e-9).ln())
        .collect();
    let (smin, smax) = (
        ls.iter().cloned().fold(f64::MAX, f64::min),
        ls.iter().cloned().fold(f64::MIN, f64::max),
    );
    let norm = |v: f64, lo: f64, hi: f64| if hi > lo { (v - lo) / (hi - lo) } else { 1.0 };
    for (p, q) in out.iter_mut().zip(&lq) {
        if !p.eligible {
            continue;
        }
        let quality = norm(*q, qmin, qmax);
        let speed = norm(p.tok_s.max(1e-9).ln(), smin, smax);
        let memory = 1.0 - (p.resident_bytes as f64 / ram_bytes as f64).min(1.0);
        let d = ((quality - knobs.quality).powi(2) * (knobs.quality > 0.0) as u8 as f64
            + (speed - knobs.speed).powi(2) * (knobs.speed > 0.0) as u8 as f64
            + (memory - knobs.memory).powi(2) * (knobs.memory > 0.0) as u8 as f64)
            .sqrt();
        // A knob at 0 means "don't care"; its axis is left out of the distance.
        p.distance = Some(round3(d));
    }
    out.sort_by(|a, b| match (a.distance, b.distance) {
        (Some(x), Some(y)) => x
            .total_cmp(&y)
            .then_with(|| a.model_sha256.cmp(&b.model_sha256)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.p_fast_enough.total_cmp(&a.p_fast_enough),
    });
    Ok(out)
}

fn round3(v: f64) -> f64 {
    if v.is_finite() {
        (v * 1000.0).round() / 1000.0
    } else {
        0.0
    }
}

// ----------------------------------------------------------------------------------------
// AR-19 frozen confirmation
// ----------------------------------------------------------------------------------------

/// Plan fixed before any confirmation run. Integers only so the hash is canonical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenPlan {
    pub kind: String,
    pub machine_id: String,
    /// Model the user runs today (kept unless the nominee wins).
    pub baseline_sha256: String,
    pub nominee_sha256: String,
    /// SHA-256 of every card used to choose the nominee (discovery set).
    pub discovery_card_sha256: Vec<String>,
    /// Exact number of paired confirmation runs required.
    pub pairs: u32,
    /// Required median gain, basis points (500 = 5 %).
    pub margin_bps: u32,
    /// Largest slowdown allowed in any single pair, basis points.
    pub max_slowdown_bps: u32,
}

pub const PLAN_KIND: &str = "nexus-fit-confirm-plan-v1";

impl FrozenPlan {
    /// Canonical SHA-256 of the plan (hex).
    pub fn sha256(&self) -> Result<String, &'static str> {
        let v = serde_json::to_value(self).map_err(|_| "plan-encode")?;
        let c = crate::nxu::canonical(&v).map_err(|_| "plan-not-canonical")?;
        Ok(hex::encode(Sha256::digest(c.as_bytes())))
    }

    fn valid(&self) -> bool {
        let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        self.kind == PLAN_KIND
            && hex64(&self.machine_id)
            && hex64(&self.baseline_sha256)
            && hex64(&self.nominee_sha256)
            && self.baseline_sha256 != self.nominee_sha256
            && self.discovery_card_sha256.len() <= MAX_OBS
            && self.discovery_card_sha256.iter().all(|h| hex64(h))
            && (1..=MAX_PAIRS as u32).contains(&self.pairs)
            && self.margin_bps <= 10_000
            && self.max_slowdown_bps <= 10_000
    }
}

/// Result of a confirmation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfirmDecision {
    /// `promote` (use the nominee) or `keep-baseline`.
    pub decision: String,
    pub reason: String,
    /// Median nominee/baseline decode speed ratio over the pairs (when computed).
    pub median_ratio: Option<f64>,
    pub pair_ratios: Vec<f64>,
}

fn keep(reason: &str) -> ConfirmDecision {
    ConfirmDecision {
        decision: "keep-baseline".into(),
        reason: reason.into(),
        median_ratio: None,
        pair_ratios: vec![],
    }
}

/// Decides a frozen plan from paired confirmation cards.
///
/// `pairs` holds `(baseline card bytes, nominee card bytes)`; each must be a valid measured
/// card for the plan's machine and model, and none may be a discovery card. Any refusal
/// keeps the baseline (fail safe).
pub fn confirm(
    plan: &FrozenPlan,
    expected_plan_sha256: &str,
    pairs: &[(Vec<u8>, Vec<u8>)],
) -> ConfirmDecision {
    if !plan.valid() {
        return keep("plan-invalid");
    }
    match plan.sha256() {
        Ok(h) if h == expected_plan_sha256 => {}
        _ => return keep("plan-changed-after-freezing"),
    }
    // SECURITY / AR-19: the full, fixed confirmation budget; no early stop and no extras.
    if pairs.len() != plan.pairs as usize {
        return keep("confirmation-count-differs-from-plan");
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut ratios = Vec::with_capacity(pairs.len());
    for (b, n) in pairs {
        let mut speeds = [0.0f64; 2];
        for (i, (bytes, want)) in [(b, &plan.baseline_sha256), (n, &plan.nominee_sha256)]
            .into_iter()
            .enumerate()
        {
            let h = hex::encode(Sha256::digest(bytes));
            if plan.discovery_card_sha256.contains(&h) {
                return keep("confirmation-reuses-a-discovery-card");
            }
            if !seen.insert(h) {
                return keep("confirmation-card-used-twice");
            }
            let Ok((card, _)) = crate::fit_card::parse_and_verify(bytes) else {
                return keep("confirmation-card-invalid");
            };
            let crate::fit_card::CardBody::Measured(m) = card.card else {
                return keep("confirmation-card-not-measured");
            };
            if m.machine_id != plan.machine_id || &m.model_sha256 != want {
                return keep("confirmation-card-for-another-machine-or-model");
            }
            let Some(v) = m.median_decode_milli_tok_s() else {
                return keep("confirmation-card-has-no-decode");
            };
            speeds[i] = v as f64;
        }
        if speeds[0] <= 0.0 {
            return keep("baseline-speed-zero");
        }
        ratios.push(speeds[1] / speeds[0]);
    }
    let mut sorted = ratios.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    let need = 1.0 + plan.margin_bps as f64 / 10_000.0;
    let floor = 1.0 - plan.max_slowdown_bps as f64 / 10_000.0;
    let worst = sorted.first().copied().unwrap_or(0.0);
    let (decision, reason) = if median < need {
        ("keep-baseline", "median gain below the margin")
    } else if worst < floor {
        (
            "keep-baseline",
            "a pair was slower than the allowed slowdown",
        )
    } else {
        (
            "promote",
            "median gain met the margin and no pair broke the slowdown limit",
        )
    };
    ConfirmDecision {
        decision: decision.into(),
        reason: reason.into(),
        median_ratio: Some(round3(median)),
        pair_ratios: ratios.into_iter().map(round3).collect(),
    }
}

/// Groups observations for reporting: (machine, arch, dtype) -> count.
pub fn observation_groups(obs: &[EtaObservation]) -> BTreeMap<(String, String, String), usize> {
    let mut m = BTreeMap::new();
    for o in obs.iter().take(MAX_OBS) {
        *m.entry((
            o.machine_id.clone(),
            o.architecture.clone(),
            o.dtype.clone(),
        ))
        .or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fit_card::*;

    fn machine(bw: u64) -> MachineCard {
        MachineCard {
            machine_id: "a".repeat(64),
            arch: "x86_64".into(),
            os: "linux".into(),
            simd: "avx2".into(),
            sockets: 1,
            physical_cores: 4,
            logical_cpus: 4,
            performance_cores: None,
            efficiency_cores: None,
            l3_total_kib: None,
            numa_nodes: 1,
            ram_total_gib: 16,
            mem_bandwidth_mb_s: Some(bw),
            bandwidth_knee_threads: Some(4),
        }
    }

    fn model(tag: char, params: u64, active: u64, arch: &str) -> ModelCard {
        ModelCard {
            model_sha256: tag.to_string().repeat(64),
            hash_scope: "file".into(),
            file_bytes: active,
            architecture: arch.into(),
            params,
            dtype_bytes: [("Q8_0".to_string(), active)].into(),
            resident_bytes: active,
            active_bytes_per_token: active,
            kv_bytes_per_token: 1024,
            moe_experts: None,
        }
    }

    fn measured(model: &ModelCard, tok_s: f64, salt: u64) -> MeasuredCard {
        // 101 tokens: decode time = 100 / tok_s seconds.
        let decode_us = (100.0 / tok_s * 1e6) as u64;
        MeasuredCard {
            width_cost_us: Vec::new(),
            batch_width: None,
            machine_id: "a".repeat(64),
            model_sha256: model.model_sha256.clone(),
            runtime: RuntimeIdentity {
                engine: "nexus-runtime".into(),
                engine_version: "0.1.0".into(),
                git_commit: None,
                settings: Default::default(),
                backend: "cpu".into(),
                quant_policy: "q8_0".into(),
            },
            workload: Workload {
                prompt_sha256: token_ids_sha256(&[salt as u32]),
                prompt_tokens: 1,
                generated_tokens: 101,
                sampler: "greedy".into(),
            },
            runs: vec![RunSample {
                ttft_us: 1000 + salt,
                total_us: 1000 + salt + decode_us,
                generated_tokens: 101,
            }],
            tokens_sha256: token_ids_sha256(&[1]),
            rss_peak_bytes: None,
            quality_milli: None,
        }
    }

    #[test]
    fn posterior_learns_eta_and_narrows() {
        let m = machine(40_000);
        let md = model('b', 500_000_000, 500_000_000, "qwen2");
        // Roofline 80 tok/s; measured 20 tok/s -> eta 0.25.
        let o = observe(&m, &md, &measured(&md, 20.0, 1)).unwrap();
        assert!((o.ln_eta.exp() - 0.25).abs() < 0.01);
        let prior = posterior(&[], &m.machine_id, "qwen2", "Q8_0");
        assert_eq!(prior.level, "prior");
        let obs = vec![o.clone(), o.clone(), o];
        let p = posterior(&obs, &m.machine_id, "qwen2", "Q8_0");
        assert_eq!((p.level.as_str(), p.n), ("group", 3));
        assert!((p.mean_ln.exp() - 0.25).abs() < 0.05, "{}", p.mean_ln.exp());
        assert!(p.sd_ln < 0.12);
        // Another architecture on the same machine is pooled, wider.
        let q = posterior(&obs, &m.machine_id, "llama", "Q8_0");
        assert_eq!(q.level, "machine");
        assert!(q.sd_ln > p.sd_ln);
    }

    #[test]
    fn recommend_respects_floor_ram_and_knobs() {
        let m = machine(40_000);
        let small = model('1', 135_000_000, 150_000_000, "llama");
        let mid = model('2', 500_000_000, 650_000_000, "qwen2");
        let big = model('3', 7_000_000_000, 7_500_000_000, "qwen2");
        let mr = &m;
        let obs: Vec<_> = [(&small, 60.0), (&mid, 15.0)]
            .iter()
            .enumerate()
            .flat_map(|(i, (md, t))| {
                (0..3)
                    .map(move |k| observe(mr, md, &measured(md, *t, (i * 10 + k) as u64)).unwrap())
            })
            .collect();
        let cands = vec![small.clone(), mid.clone(), big.clone()];
        // Speed-first, floor 10 tok/s, 8 GB RAM: big is too slow (~1.3 tok/s) -> not eligible.
        let r = recommend(
            &m,
            &cands,
            &obs,
            Knobs {
                quality: 0.0,
                speed: 1.0,
                memory: 0.0,
            },
            10.0,
            8_000_000_000,
        )
        .unwrap();
        assert_eq!(r[0].model_sha256, small.model_sha256);
        assert!(
            !r.iter()
                .find(|p| p.model_sha256 == big.model_sha256)
                .unwrap()
                .eligible
        );
        // Quality-first: the larger eligible model wins.
        let r = recommend(
            &m,
            &cands,
            &obs,
            Knobs {
                quality: 1.0,
                speed: 0.0,
                memory: 0.0,
            },
            10.0,
            8_000_000_000,
        )
        .unwrap();
        assert_eq!(r[0].model_sha256, mid.model_sha256);
        // RAM below the mid model: only small is eligible.
        let r = recommend(
            &m,
            &cands,
            &obs,
            Knobs {
                quality: 1.0,
                speed: 0.0,
                memory: 0.0,
            },
            10.0,
            400_000_000,
        )
        .unwrap();
        assert_eq!(r[0].model_sha256, small.model_sha256);
        assert!(r[0].tok_s_p10 < r[0].tok_s && r[0].tok_s < r[0].tok_s_p90);
        // Bad input refused.
        assert!(recommend(
            &m,
            &cands,
            &obs,
            Knobs {
                quality: 2.0,
                speed: 0.0,
                memory: 0.0
            },
            10.0,
            1
        )
        .is_err());
        assert!(recommend(
            &m,
            &cands,
            &obs,
            Knobs {
                quality: 1.0,
                speed: 0.0,
                memory: 0.0
            },
            f64::NAN,
            1
        )
        .is_err());
    }

    fn card_bytes(m: MeasuredCard) -> Vec<u8> {
        let mut c = FitCard::new(CardBody::Measured(m));
        c.created_at = 1_800_000_000;
        serde_json::to_vec(&c).unwrap()
    }

    #[test]
    fn frozen_confirmation_promotes_only_on_a_clean_win() {
        let base = model('b', 1, 1, "qwen2");
        let nom = model('c', 1, 1, "qwen2");
        let discovery = card_bytes(measured(&nom, 30.0, 999));
        let mut plan = FrozenPlan {
            kind: PLAN_KIND.into(),
            machine_id: "a".repeat(64),
            baseline_sha256: base.model_sha256.clone(),
            nominee_sha256: nom.model_sha256.clone(),
            discovery_card_sha256: vec![hex::encode(Sha256::digest(&discovery))],
            pairs: 3,
            margin_bps: 500,
            max_slowdown_bps: 2500,
        };
        let h = plan.sha256().unwrap();
        let pairs = |nom_speeds: [f64; 3]| -> Vec<(Vec<u8>, Vec<u8>)> {
            nom_speeds
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        card_bytes(measured(&base, 20.0, i as u64)),
                        card_bytes(measured(&nom, *s, 100 + i as u64)),
                    )
                })
                .collect()
        };
        assert_eq!(
            confirm(&plan, &h, &pairs([24.0, 25.0, 23.0])).decision,
            "promote"
        );
        // Gain under 5 %: keep.
        assert_eq!(
            confirm(&plan, &h, &pairs([20.5, 20.6, 20.4])).decision,
            "keep-baseline"
        );
        // One pair 30 % slower: keep even with a good median.
        assert_eq!(
            confirm(&plan, &h, &pairs([30.0, 30.0, 14.0])).reason,
            "a pair was slower than the allowed slowdown"
        );
        // Incomplete budget (peeking / early stop): keep.
        let mut p2 = pairs([24.0, 25.0, 23.0]);
        p2.pop();
        assert_eq!(
            confirm(&plan, &h, &p2).reason,
            "confirmation-count-differs-from-plan"
        );
        // A discovery card reused as confirmation: keep.
        let mut p3 = pairs([24.0, 25.0, 23.0]);
        p3[0].1 = discovery.clone();
        assert_eq!(
            confirm(&plan, &h, &p3).reason,
            "confirmation-reuses-a-discovery-card"
        );
        // Plan edited after freezing: keep.
        plan.margin_bps = 0;
        assert_eq!(
            confirm(&plan, &h, &pairs([24.0, 25.0, 23.0])).reason,
            "plan-changed-after-freezing"
        );
    }

    #[test]
    fn phi_is_accurate() {
        assert!((phi(0.0) - 0.5).abs() < 1e-7);
        assert!((phi(1.2816) - 0.9).abs() < 1e-4);
        assert!((phi(-1.96) - 0.025).abs() < 1e-4);
    }
}
