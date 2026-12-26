// =============================================================================
// File: crates/nexus-bench/src/router_comparison.rs
// Purpose: U22 (RTR-CMP-01..04) — 3-way competitive routing benchmark scorecard
//          (9Router-Nexus vs OmniRoute-Nexus vs Nexus Native Router), latency
//          decomposition (T_total = T_routing + T_provider + T_inference + T_transfer),
//          and loopback-only OmniRoute sidecar config validation.
// State:   arithmetic and data types only. Nothing here starts, contacts or tests a
//          router, and no program starts an OmniRoute sidecar. `nexus-bench
//          router-compare` prints the order of turns, not a result.
// Security references: NIST SP 800-53 SC-7 / AC-3 / AU-10, OWASP ASVS V5/V13,
//                      CWE-20, CWE-284, CWE-532, CWE-918.
// =============================================================================

use serde::{Deserialize, Serialize};
use url_check::validate_loopback_or_remote;

/// Three independently maintained router candidates evaluated side-by-side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterCandidate {
    NineRouter,
    OmniRoute,
    NexusNative,
}

/// Seven benchmark dimensions in normalized [0.0, 100.0] points matching the evaluation weights:
/// quality 30%, routing 20%, latency 15%, reliability 10%, efficiency 10%, cost 10%, security 5%.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RouterScoreDimensions {
    pub task_quality: f64,
    pub routing_decision: f64,
    pub latency_responsiveness: f64,
    pub reliability_fallback: f64,
    pub resource_efficiency: f64,
    pub cost_efficiency: f64,
    pub security_isolation: f64,
}

/// Security threshold gate: a candidate that exposes credentials or permits unauthorized
/// tool execution cannot become the production foundation regardless of raw speed/quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityThresholdGate {
    pub exposes_credentials: bool,
    pub permits_unauthorized_tools: bool,
}

impl SecurityThresholdGate {
    pub fn passed(self) -> bool {
        !self.exposes_credentials && !self.permits_unauthorized_tools
    }
}

/// Four-stage request latency breakdown (`T_total = T_routing + T_provider + T_inference + T_transfer`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LatencyBreakdown {
    pub t_routing_ms: f64,
    pub t_provider_ms: f64,
    pub t_inference_ms: f64,
    pub t_transfer_ms: f64,
}

impl LatencyBreakdown {
    pub fn t_total_ms(self) -> f64 {
        self.t_routing_ms.max(0.0)
            + self.t_provider_ms.max(0.0)
            + self.t_inference_ms.max(0.0)
            + self.t_transfer_ms.max(0.0)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RankedRouterCandidate {
    pub candidate: RouterCandidate,
    pub weighted_score: f64,
    pub eligible_foundation: bool,
}

/// Computes the exact weighted scorecard (30/20/15/10/10/10/5) and foundation eligibility.
pub fn score_router_candidate(
    candidate: RouterCandidate,
    dims: RouterScoreDimensions,
    gate: SecurityThresholdGate,
) -> RankedRouterCandidate {
    let clamp = |x: f64| {
        if x.is_finite() {
            x.clamp(0.0, 100.0)
        } else {
            0.0
        }
    };
    let weighted = 0.30 * clamp(dims.task_quality)
        + 0.20 * clamp(dims.routing_decision)
        + 0.15 * clamp(dims.latency_responsiveness)
        + 0.10 * clamp(dims.reliability_fallback)
        + 0.10 * clamp(dims.resource_efficiency)
        + 0.10 * clamp(dims.cost_efficiency)
        + 0.05 * clamp(dims.security_isolation);
    RankedRouterCandidate {
        candidate,
        weighted_score: (weighted * 100.0).round() / 100.0,
        eligible_foundation: gate.passed(),
    }
}

/// Ranks evaluated candidates, putting eligible foundations ahead of disqualified candidates.
pub fn rank_router_candidates(mut items: Vec<RankedRouterCandidate>) -> Vec<RankedRouterCandidate> {
    items.sort_by(|a, b| {
        b.eligible_foundation
            .cmp(&a.eligible_foundation)
            .then_with(|| {
                b.weighted_score
                    .partial_cmp(&a.weighted_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    items
}

/// Settings that an OmniRoute sidecar of NEXUS Desktop would need. No program uses them yet: the desktop does not start
/// or configure OmniRoute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmniRouteSidecarConfig {
    pub base_url: String,
    pub data_dir_name: String,
    pub secret_namespace: String,
    pub expose_secrets_to_ui: bool,
}

impl OmniRouteSidecarConfig {
    /// Validates loopback binding, secret isolation, and UI secret non-exposure (CWE-918, CWE-522).
    pub fn validate(&self, allow_remote: bool) -> Result<(), String> {
        if self.expose_secrets_to_ui {
            return Err("omniroute must never expose provider credentials to the frontend".into());
        }
        if self.secret_namespace.trim().is_empty() || self.secret_namespace == "9router" {
            return Err("omniroute must keep an isolated secret namespace".into());
        }
        if self.data_dir_name.trim().is_empty()
            || self.data_dir_name.contains("..")
            || self.data_dir_name.contains('/')
            || self.data_dir_name.contains('\\')
        {
            return Err("invalid isolated data_dir_name".into());
        }
        validate_loopback_or_remote(&self.base_url, allow_remote)
    }
}

/// Thermal/warmup state separated in controlled A/B/C comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalState {
    Cold,
    Warm,
}

/// Pass-1 deterministic simulation vs Pass-2 real live workload runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkPass {
    Simulation,
    RealWorkload,
}

/// Eleven standard benchmark categories A..K tracked across the 3 routers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadCategory {
    CodingSoftwareEngineering,
    ReasoningKnowledge,
    MathScience,
    ImageUnderstanding,
    ImageGeneration,
    AudioSpeech,
    VideoUnderstanding,
    LongContext,
    AgenticWorkflows,
    EmbeddingsRetrieval,
    SecurityRobustness,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StatisticalSummary {
    pub n: usize,
    pub mean: f64,
    pub stdev: f64,
    pub ci95_low: f64,
    pub ci95_high: f64,
    pub p50: f64,
    pub p95: f64,
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Computes sample mean, sample standard deviation, 95% t-interval, p50, and p95.
pub fn summarize_samples(samples: &[f64]) -> Result<StatisticalSummary, String> {
    if samples.is_empty() || !samples.iter().all(|v| v.is_finite()) {
        return Err("samples must be non-empty finite numbers".into());
    }
    let n = samples.len();
    let mean = samples.iter().sum::<f64>() / n as f64;
    let stdev = if n > 1 {
        let var = samples
            .iter()
            .map(|&v| {
                let d = v - mean;
                d * d
            })
            .sum::<f64>()
            / (n - 1) as f64;
        var.sqrt()
    } else {
        0.0
    };
    let t_crit = if n >= 120 {
        1.960
    } else if n >= 30 {
        2.045
    } else if n >= 10 {
        2.262
    } else if n >= 2 {
        2.776
    } else {
        0.0
    };
    let half = t_crit * (stdev / (n as f64).sqrt());
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    Ok(StatisticalSummary {
        n,
        mean: round2(mean),
        stdev: round2(stdev),
        ci95_low: round2(mean - half),
        ci95_high: round2(mean + half),
        p50: round2(percentile_sorted(&sorted, 0.50)),
        p95: round2(percentile_sorted(&sorted, 0.95)),
    })
}

/// Generates a deterministic balanced-start & pseudo-randomized 3-router schedule (default 30 reps).
pub fn balanced_randomized_schedule(
    repetitions: usize,
    seed: u64,
) -> Result<Vec<[RouterCandidate; 3]>, String> {
    if repetitions == 0 || repetitions > 1000 {
        return Err("repetitions must be in 1..=1000".into());
    }
    let perms = [
        [
            RouterCandidate::NexusNative,
            RouterCandidate::NineRouter,
            RouterCandidate::OmniRoute,
        ],
        [
            RouterCandidate::NineRouter,
            RouterCandidate::OmniRoute,
            RouterCandidate::NexusNative,
        ],
        [
            RouterCandidate::OmniRoute,
            RouterCandidate::NexusNative,
            RouterCandidate::NineRouter,
        ],
        [
            RouterCandidate::NexusNative,
            RouterCandidate::OmniRoute,
            RouterCandidate::NineRouter,
        ],
        [
            RouterCandidate::NineRouter,
            RouterCandidate::NexusNative,
            RouterCandidate::OmniRoute,
        ],
        [
            RouterCandidate::OmniRoute,
            RouterCandidate::NineRouter,
            RouterCandidate::NexusNative,
        ],
    ];
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut schedule = Vec::with_capacity(repetitions);
    for i in 0..repetitions {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        // Balance first-position lead across the 3 routers (i % 3), pick between the 2 remaining orders via PRNG.
        let flip = (z & 1) as usize;
        let idx = (i % 3) + flip * 3;
        schedule.push(perms[idx]);
    }
    Ok(schedule)
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RouterTrialSample {
    pub candidate: RouterCandidate,
    pub dimensions: RouterScoreDimensions,
    pub latency: LatencyBreakdown,
    pub gate: SecurityThresholdGate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateBenchmarkSummary {
    pub candidate: RouterCandidate,
    pub eligible_foundation: bool,
    pub score_stats: StatisticalSummary,
    pub total_latency_stats: StatisticalSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreeWayBenchmarkReport {
    pub pass: BenchmarkPass,
    pub thermal_state: ThermalState,
    pub candidates: Vec<CandidateBenchmarkSummary>,
    pub winner: Option<RouterCandidate>,
}

/// Aggregates Pass-1 or Pass-2 A/B/C repetitions with security-gate disqualification.
pub fn evaluate_three_way_benchmark(
    pass: BenchmarkPass,
    thermal_state: ThermalState,
    trials: &[RouterTrialSample],
) -> Result<ThreeWayBenchmarkReport, String> {
    let mut summaries = Vec::new();
    for cand in [
        RouterCandidate::NexusNative,
        RouterCandidate::NineRouter,
        RouterCandidate::OmniRoute,
    ] {
        let mut scores = Vec::new();
        let mut latencies = Vec::new();
        let mut eligible = true;
        for t in trials.iter().filter(|t| t.candidate == cand) {
            let ranked = score_router_candidate(cand, t.dimensions, t.gate);
            eligible &= ranked.eligible_foundation;
            scores.push(ranked.weighted_score);
            latencies.push(t.latency.t_total_ms());
        }
        if scores.is_empty() {
            return Err(format!("missing trials for candidate {cand:?}"));
        }
        summaries.push(CandidateBenchmarkSummary {
            candidate: cand,
            eligible_foundation: eligible,
            score_stats: summarize_samples(&scores)?,
            total_latency_stats: summarize_samples(&latencies)?,
        });
    }
    summaries.sort_by(|a, b| {
        b.eligible_foundation
            .cmp(&a.eligible_foundation)
            .then_with(|| {
                b.score_stats
                    .mean
                    .partial_cmp(&a.score_stats.mean)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    let winner = summaries
        .first()
        .filter(|s| s.eligible_foundation)
        .map(|s| s.candidate);
    Ok(ThreeWayBenchmarkReport {
        pass,
        thermal_state,
        candidates: summaries,
        winner,
    })
}

mod url_check {
    pub fn validate_loopback_or_remote(raw: &str, allow_remote: bool) -> Result<(), String> {
        let s = raw.trim();
        let Some((scheme, rest)) = s.split_once("://") else {
            return Err("omniroute URL must include http:// or https://".into());
        };
        if !matches!(scheme, "http" | "https") {
            return Err("omniroute URL scheme must be http or https".into());
        }
        if rest.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err("omniroute URL must not contain userinfo, query, or fragment".into());
        }
        let host_port = rest.split('/').next().unwrap_or("");
        let host = if host_port.starts_with('[') {
            host_port
                .split(']')
                .next()
                .unwrap_or("")
                .trim_start_matches('[')
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
        if !allow_remote && !is_loopback {
            return Err("omniroute URL must target loopback by default (CWE-918)".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u22_weighted_scorecard_and_security_threshold_gate() {
        let high_but_leaky = score_router_candidate(
            RouterCandidate::NineRouter,
            RouterScoreDimensions {
                task_quality: 95.0,
                routing_decision: 90.0,
                latency_responsiveness: 95.0,
                reliability_fallback: 90.0,
                resource_efficiency: 90.0,
                cost_efficiency: 90.0,
                security_isolation: 0.0,
            },
            SecurityThresholdGate {
                exposes_credentials: true,
                permits_unauthorized_tools: false,
            },
        );
        let safe_omni = score_router_candidate(
            RouterCandidate::OmniRoute,
            RouterScoreDimensions {
                task_quality: 88.0,
                routing_decision: 86.0,
                latency_responsiveness: 82.0,
                reliability_fallback: 90.0,
                resource_efficiency: 85.0,
                cost_efficiency: 88.0,
                security_isolation: 95.0,
            },
            SecurityThresholdGate {
                exposes_credentials: false,
                permits_unauthorized_tools: false,
            },
        );
        let ranked = rank_router_candidates(vec![high_but_leaky, safe_omni]);
        assert_eq!(ranked[0].candidate, RouterCandidate::OmniRoute);
        assert!(ranked[0].eligible_foundation);
        assert!(!ranked[1].eligible_foundation);
    }

    #[test]
    fn u22_latency_decomposition_and_omniroute_ssrf_guard() {
        let lat = LatencyBreakdown {
            t_routing_ms: 12.5,
            t_provider_ms: 18.0,
            t_inference_ms: 145.5,
            t_transfer_ms: 4.0,
        };
        assert!((lat.t_total_ms() - 180.0).abs() < 1e-9);

        let good = OmniRouteSidecarConfig {
            base_url: "http://127.0.0.1:20128".into(),
            data_dir_name: "omniroute-data".into(),
            secret_namespace: "omniroute-nexus".into(),
            expose_secrets_to_ui: false,
        };
        good.validate(false).expect("loopback config valid");

        let ssrf = OmniRouteSidecarConfig {
            base_url: "http://169.254.169.254/latest".into(),
            ..good.clone()
        };
        assert!(ssrf.validate(false).is_err());

        let leak = OmniRouteSidecarConfig {
            expose_secrets_to_ui: true,
            ..good
        };
        assert!(leak.validate(false).is_err());
    }

    #[test]
    fn u22_30rep_randomized_schedule_and_statistical_report() {
        let sched = balanced_randomized_schedule(30, 42).expect("30-rep schedule");
        assert_eq!(sched.len(), 30);
        let native_first = sched
            .iter()
            .filter(|r| r[0] == RouterCandidate::NexusNative)
            .count();
        assert_eq!(native_first, 10);

        let stats = summarize_samples(&[100.0, 101.0, 102.0]).expect("stats");
        assert_eq!(stats.n, 3);
        assert_eq!(stats.mean, 101.0);
        assert!(stats.ci95_low < stats.mean && stats.ci95_high > stats.mean);

        let mut trials = Vec::new();
        for i in 0..30 {
            let delta = (i % 3) as f64;
            for (cand, base_q, lat_r, leaky) in [
                (RouterCandidate::NexusNative, 89.0, 6.0, false),
                (RouterCandidate::NineRouter, 93.0, 5.0, true),
                (RouterCandidate::OmniRoute, 86.0, 11.0, false),
            ] {
                trials.push(RouterTrialSample {
                    candidate: cand,
                    dimensions: RouterScoreDimensions {
                        task_quality: base_q + delta,
                        routing_decision: 85.0,
                        latency_responsiveness: 88.0,
                        reliability_fallback: 90.0,
                        resource_efficiency: 87.0,
                        cost_efficiency: 86.0,
                        security_isolation: if leaky { 0.0 } else { 98.0 },
                    },
                    latency: LatencyBreakdown {
                        t_routing_ms: lat_r + delta,
                        t_provider_ms: 14.0,
                        t_inference_ms: 60.0,
                        t_transfer_ms: 3.0,
                    },
                    gate: SecurityThresholdGate {
                        exposes_credentials: leaky,
                        permits_unauthorized_tools: false,
                    },
                });
            }
        }
        let report =
            evaluate_three_way_benchmark(BenchmarkPass::Simulation, ThermalState::Warm, &trials)
                .expect("report");
        assert_eq!(report.winner, Some(RouterCandidate::NexusNative));
        assert!(!report.candidates[2].eligible_foundation);
    }
}
