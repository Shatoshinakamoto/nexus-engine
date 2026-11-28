// =============================================================================
// File: crates/nexus-runtime/src/fidelity_gate.rs
// Purpose: The conversion fidelity threshold (`UNX-QA-12`, `UNX-GAP-20`): a
//          conversion whose measured fidelity is below the stated threshold
//          is not committed unless the user accepts it, and the acceptance is
//          recorded in the lineage entry. The metric today is the weight
//          cosine similarity the compiler already measures - a diagnostic,
//          not a task-level measure (`UNX-D15`); the thresholds are
//          provisional registry data until `UNX-QA-01`'s corpus exists, and
//          every hold names the threshold and the measured value.
// Security controls:
//   - `CWE-20`/`CWE-757`: thresholds come from the registry file compiled
//     into the binary; a caller may only request a *stricter* threshold, and
//     a malicious or broken value is bounded (0.0..=1.0) - the registry
//     never loosens a gate, and NaN is refused.
//   - `CWE-400`: bounded policy label length; the registry is small and
//     static, nothing user-controlled grows it.
// Dependencies: `serde_json` only (the registry is embedded).
// =============================================================================

use serde::{Deserialize, Serialize};

/// The registry, compiled into the binary so the gate cannot be bypassed by
/// hiding the file (`UNX-QA-12`; the same pattern as the other registries).
pub const FIDELITY_THRESHOLDS_JSON: &str =
    include_str!("../../../registry/unx-fidelity-thresholds.json");

/// One policy's threshold row from the registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThresholdRow {
    /// Quantization policy label (`ternary-hybrid`, `ternary-all`, `q8_0`,
    /// `q4_0`, `f16`), or `*` for the default row.
    pub policy: String,
    /// The minimum measured mean cosine similarity, or `null` when the
    /// policy is not gated (`not-applicable` / `not-configured`).
    #[serde(default)]
    pub min_mean_cosine_similarity: Option<f64>,
    /// `provisional` | `not-applicable` | `not-configured`.
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ThresholdRegistry {
    #[serde(rename = "schema")]
    #[allow(dead_code)]
    schema: String,
    basis: String,
    #[allow(dead_code)]
    metric: String,
    #[serde(rename = "metric_note")]
    #[allow(dead_code)]
    metric_note: String,
    thresholds: Vec<ThresholdRow>,
}

/// What the gate decided for one conversion (`UNX-QA-12`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateVerdict {
    /// `pass` | `hold` | `not-applicable` | `not-configured`.
    pub verdict: String,
    /// The registry's basis line, so the record states the threshold's
    /// provenance (provisional until measured).
    pub basis: String,
    /// The threshold that applied, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// The measured value the verdict used, when it existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured: Option<f64>,
    /// Fixed reason; names the threshold and the measured value for holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GateVerdict {
    /// Whether the conversion may be committed without acceptance.
    pub fn committable(&self) -> bool {
        self.verdict != "hold"
    }
}

#[allow(private_interfaces)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Parses the embedded registry; the file is trusted repo content, but a
/// malformed row is refused loudly rather than silently skipping the gate.
pub fn load_registry() -> std::result::Result<ThresholdRegistry, String> {
    let reg: ThresholdRegistry = serde_json::from_str(FIDELITY_THRESHOLDS_JSON)
        .map_err(|e| format!("the fidelity threshold registry is malformed: {e}"))?;
    if reg.thresholds.is_empty() {
        return Err("the fidelity threshold registry has no rows".to_string());
    }
    for row in &reg.thresholds {
        if row.policy.is_empty() || row.policy.len() > 32 {
            return Err(format!(
                "the fidelity threshold registry has a policy label of length {} (expected 1..=32)",
                row.policy.len()
            ));
        }
        if let Some(t) = row.min_mean_cosine_similarity {
            if !(0.0..=1.0).contains(&t) {
                return Err(format!(
                    "the fidelity threshold for policy '{}' is {t}; expected 0.0..=1.0",
                    row.policy
                ));
            }
        }
        if !matches!(
            row.status.as_str(),
            "provisional" | "not-applicable" | "not-configured"
        ) {
            return Err(format!(
                "the fidelity threshold row for policy '{}' has unknown status '{}'",
                row.policy, row.status
            ));
        }
    }
    Ok(reg)
}

/// Evaluates the gate for one conversion (`UNX-QA-12`). `requested_min` is a
/// caller-requested *stricter* threshold (an override that can only tighten
/// the gate); `None` uses the registry. A policy row without a threshold is
/// `not-applicable` (lossless) or `not-configured`; a gated policy with no
/// measured value is held - missing fidelity is never a pass.
pub fn evaluate(
    policy: &str,
    measured_mean_cosine_similarity: Option<f64>,
    requested_min: Option<f64>,
) -> std::result::Result<GateVerdict, String> {
    if let Some(min) = requested_min {
        // A caller override may only tighten: bound it to the valid range;
        // NaN fails the range check.
        if !(0.0..=1.0).contains(&min) {
            return Err(format!(
                "the requested fidelity threshold {min} is outside 0.0..=1.0"
            ));
        }
    }
    let reg = load_registry()?;
    let row = reg
        .thresholds
        .iter()
        .find(|r| r.policy == policy)
        .or_else(|| reg.thresholds.iter().find(|r| r.policy == "*"))
        .ok_or_else(|| "the fidelity threshold registry has no default row".to_string())?;
    // The effective threshold is the stricter of registry and request: the
    // threshold is a minimum, so stricter = higher, and a caller override can
    // only raise the bar, never lower it.
    let threshold = match (row.min_mean_cosine_similarity, requested_min) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (None, b) => b,
        (Some(a), None) => Some(a),
    };
    let verdict = match threshold {
        None => GateVerdict {
            verdict: if row.status == "not-applicable" {
                "not-applicable".to_string()
            } else {
                "not-configured".to_string()
            },
            basis: reg.basis.clone(),
            threshold: None,
            measured: measured_mean_cosine_similarity,
            reason: None,
        },
        Some(t) => match measured_mean_cosine_similarity {
            Some(m) if m >= t => GateVerdict {
                verdict: "pass".to_string(),
                basis: reg.basis.clone(),
                threshold: Some(t),
                measured: Some(m),
                reason: None,
            },
            Some(m) => GateVerdict {
                verdict: "hold".to_string(),
                basis: reg.basis.clone(),
                threshold: Some(t),
                measured: Some(m),
                reason: Some(format!(
                    "the conversion measured a mean cosine similarity of {m:.4}, below the \
                     {t:.4} threshold for policy '{policy}'; the output was not committed. \
                     Re-run with accept_low_fidelity=true to accept it (the acceptance is \
                     recorded in the lineage ledger)."
                )),
            },
            None => GateVerdict {
                verdict: "hold".to_string(),
                basis: reg.basis.clone(),
                threshold: Some(t),
                measured: None,
                reason: Some(format!(
                    "the conversion produced no fidelity metrics, so it cannot be checked \
                     against the {t:.4} threshold for policy '{policy}'; the output was not \
                     committed. Re-run with accept_low_fidelity=true to accept it (the \
                     acceptance is recorded in the lineage ledger)."
                )),
            },
        },
    };
    Ok(verdict)
}

/// The gate record appended to a lineage entry (`UNX-QA-12`): what the gate
/// decided, what it measured, and whether the user accepted a hold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FidelityGateRecord {
    /// `pass` | `hold-accepted` | `not-applicable` | `not-configured`.
    /// A refused hold records no lineage entry at all (the output was
    /// removed and the conversion failed).
    pub verdict: String,
    /// The registry basis line (provenance of the threshold).
    pub basis: String,
    /// The threshold that applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// The measured mean cosine similarity, when one existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured: Option<f64>,
    /// Whether the caller accepted a hold.
    pub accepted_by_user: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_parses_and_bounds_every_row() {
        let reg = load_registry().unwrap();
        assert_eq!(reg.schema, "unx-fidelity-thresholds/v1");
        assert!(
            reg.basis.contains("provisional"),
            "the basis states the threshold provenance"
        );
        // Every row is bounded and the default row exists.
        assert!(reg.thresholds.iter().any(|r| r.policy == "*"));
        for r in &reg.thresholds {
            if let Some(t) = r.min_mean_cosine_similarity {
                assert!((0.0..=1.0).contains(&t), "{}: {t}", r.policy);
            }
        }
        // The known policies are all present; f16 is lossless (not gated).
        for p in ["ternary-hybrid", "ternary-all", "q8_0", "q4_0", "f16"] {
            assert!(reg.thresholds.iter().any(|r| r.policy == p), "missing {p}");
        }
        assert!(reg
            .thresholds
            .iter()
            .find(|r| r.policy == "f16")
            .unwrap()
            .min_mean_cosine_similarity
            .is_none());
    }

    #[test]
    fn holds_below_the_threshold_and_names_threshold_and_measured() {
        let v = evaluate("ternary-hybrid", Some(0.95), None).unwrap();
        assert_eq!(v.verdict, "hold");
        assert_eq!(v.threshold, Some(0.98));
        assert_eq!(v.measured, Some(0.95));
        let reason = v.reason.clone().unwrap();
        assert!(reason.contains("0.9500"), "{reason}");
        assert!(reason.contains("0.9800"), "{reason}");
        assert!(reason.contains("accept_low_fidelity=true"), "{reason}");
        assert!(!v.committable());
        // At and above the threshold passes.
        let v = evaluate("ternary-hybrid", Some(0.98), None).unwrap();
        assert_eq!(v.verdict, "pass");
        assert!(v.committable());
    }

    #[test]
    fn missing_metrics_hold_and_never_pass() {
        let v = evaluate("ternary-all", None, None).unwrap();
        assert_eq!(v.verdict, "hold");
        assert!(v.measured.is_none());
        assert!(v.reason.unwrap().contains("no fidelity metrics"));
    }

    #[test]
    fn lossless_and_unknown_policies_are_not_gated() {
        let v = evaluate("f16", Some(0.5), None).unwrap();
        assert_eq!(v.verdict, "not-applicable");
        assert!(v.committable());
        // An unknown policy falls to the default row: not-configured, pass.
        let v = evaluate("mystery-policy", Some(0.5), None).unwrap();
        assert_eq!(v.verdict, "not-configured");
        assert!(v.committable());
    }

    #[test]
    fn caller_overrides_only_tighten_and_are_bounded() {
        // A stricter caller threshold can hold a conversion the registry
        // would pass.
        let v = evaluate("ternary-hybrid", Some(0.985), Some(0.999)).unwrap();
        assert_eq!(v.verdict, "hold");
        assert_eq!(v.threshold, Some(0.999));
        // A looser caller threshold cannot loosen the registry gate: the
        // stricter of the two applies.
        let v = evaluate("ternary-hybrid", Some(0.975), Some(0.5)).unwrap();
        assert_eq!(v.verdict, "hold");
        assert_eq!(
            v.threshold,
            Some(0.98),
            "the registry threshold stays in force"
        );
        // Out-of-range and NaN overrides are refused outright.
        assert!(evaluate("q8_0", Some(1.0), Some(1.5)).is_err());
        assert!(evaluate("q8_0", Some(1.0), Some(-0.5)).is_err());
        assert!(evaluate("q8_0", Some(1.0), Some(f64::NAN)).is_err());
        // The boundary values are legal overrides.
        assert!(evaluate("q8_0", Some(1.0), Some(0.0)).is_ok());
        assert!(evaluate("q8_0", Some(1.0), Some(1.0)).is_ok());
    }

    #[test]
    fn the_acceptance_record_shape_is_stable() {
        let rec = FidelityGateRecord {
            verdict: "hold-accepted".to_string(),
            basis: "provisional".to_string(),
            threshold: Some(0.99),
            measured: Some(0.95),
            accepted_by_user: true,
        };
        let v: serde_json::Value = serde_json::to_value(&rec).unwrap();
        assert_eq!(v["verdict"], "hold-accepted");
        assert_eq!(v["accepted_by_user"], true);
        assert_eq!(v["threshold"], 0.99);
        assert_eq!(v["measured"], 0.95);
    }
}
