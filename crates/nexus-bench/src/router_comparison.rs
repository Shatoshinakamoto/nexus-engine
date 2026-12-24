// =============================================================================
// File: crates/nexus-bench/src/router_comparison.rs
// Purpose: U22 (RTR-CMP-01..04) — 3-way competitive routing benchmark scorecard
//          (9Router-Nexus vs OmniRoute-Nexus vs Nexus Native Router), latency
//          decomposition (T_total = T_routing + T_provider + T_inference + T_transfer),
//          and loopback-only OmniRoute sidecar config validation.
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

/// Sidecar configuration for OmniRoute-Nexus inside NEXUS Desktop.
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
}
