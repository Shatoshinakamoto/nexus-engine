// =============================================================================
// File: crates/nexus-runtime/src/anti_goodhart.rs
// Purpose: Anti-Goodhart / 3-loop promotion gate inspired by Anthropic's
//          Python->Rust Messages API migration (_ilmo4UVkdU): rejects agent
//          claims backed only by synthetic unit tests when real-traffic /
//          shadow parity coverage or independent review is missing.
// Security controls:
//   - CWE-20 / CWE-754: validates basis-point bounds (0..=10_000) and fails
//     closed on divergence or modified test directories.
//   - NIST SP 800-53 SA-11 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Anti-Goodhart shadow-parity promotion gate (`_ilmo4UVkdU`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned for out-of-range basis points.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AntiGoodhartError {
    #[error("basis points must be in 0..=10000")]
    InvalidBasisPoints,
}

/// Measured verification rates in integer basis points (`0..=10_000` = `0..=100%`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntiGoodhartRequest {
    pub synthetic_pass_bps: u32,
    pub shadow_parity_bps: u32,
    pub shadow_samples: u32,
    #[serde(default)]
    pub min_shadow_samples: u32,
    #[serde(default)]
    pub min_shadow_parity_bps: u32,
    pub independent_review_ok: bool,
    #[serde(default)]
    pub agent_modified_test_dir: bool,
}

/// Promotion decision with explicit refusal reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiGoodhartDecision {
    pub approved: bool,
    pub reasons: Vec<String>,
}

/// Evaluates whether real-traffic shadow parity supports promoting an agent change.
pub fn evaluate_anti_goodhart(
    req: &AntiGoodhartRequest,
) -> Result<AntiGoodhartDecision, AntiGoodhartError> {
    if req.synthetic_pass_bps > 10_000
        || req.shadow_parity_bps > 10_000
        || req.min_shadow_parity_bps > 10_000
    {
        return Err(AntiGoodhartError::InvalidBasisPoints);
    }
    let min_samples = if req.min_shadow_samples == 0 {
        20
    } else {
        req.min_shadow_samples
    };
    let min_parity = if req.min_shadow_parity_bps == 0 {
        9_500
    } else {
        req.min_shadow_parity_bps
    };

    let mut reasons = Vec::new();
    if req.agent_modified_test_dir {
        reasons.push("agent_modified_test_dir_requires_human_audit".to_string());
    }
    if !req.independent_review_ok {
        reasons.push("missing_independent_reviewer_approval".to_string());
    }
    if req.shadow_samples < min_samples {
        reasons.push("insufficient_shadow_traffic_samples".to_string());
    }
    if req.shadow_parity_bps < min_parity {
        reasons.push("shadow_parity_below_threshold".to_string());
    }
    if req.synthetic_pass_bps >= 9_500 && req.shadow_parity_bps < 5_000 {
        reasons.push("goodhart_divergence_synthetic_vs_real".to_string());
    }
    Ok(AntiGoodhartDecision {
        approved: reasons.is_empty(),
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_synthetic_vs_shadow_divergence_and_accepts_parity() {
        let bad = evaluate_anti_goodhart(&AntiGoodhartRequest {
            synthetic_pass_bps: 9_800,
            shadow_parity_bps: 650,
            shadow_samples: 100,
            min_shadow_samples: 0,
            min_shadow_parity_bps: 0,
            independent_review_ok: true,
            agent_modified_test_dir: false,
        })
        .unwrap();
        assert!(!bad.approved);
        assert!(bad.reasons.iter().any(|r| r.contains("goodhart")));

        let ok = evaluate_anti_goodhart(&AntiGoodhartRequest {
            synthetic_pass_bps: 9_900,
            shadow_parity_bps: 9_850,
            shadow_samples: 50,
            min_shadow_samples: 0,
            min_shadow_parity_bps: 0,
            independent_review_ok: true,
            agent_modified_test_dir: false,
        })
        .unwrap();
        assert!(ok.approved && ok.reasons.is_empty());
    }
}
