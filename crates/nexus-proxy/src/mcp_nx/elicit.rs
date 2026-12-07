// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/elicit.rs
// Purpose: Interactive parameter elicitation (CAP-311). Before a write or destructive
//          tool runs, each required argument is checked:
//            - missing and no candidates      -> ask the user
//            - the model's candidate values are spread out (normalised Shannon
//              entropy above the threshold, or top probability below 0.8)
//                                              -> ask the user with a choice card
//            - one confident candidate        -> fill it in and run
//          Readonly tools are never paused. The candidate distribution comes from the
//          caller (for example the epistemic head of the typed output ports or the
//          sampler's top-k for that argument); this module does not guess values.
// Inputs:  tool spec, model arguments, per-argument candidate distributions.
// Outputs: `Dispatch::Run(args)` or `Dispatch::Ask(ChoiceCard)`.
// Security controls:
//   - OWASP LLM08 (excessive agency) / NIST AC-6: no guessed values for state-changing
//     calls; the person picks.
//   - CWE-20: probabilities must be finite and non-negative; at most 16 candidates.
// Dependencies: serde_json.
// =============================================================================

use super::catalog::ToolSpec;
use super::{McpNxError, Result};
use serde_json::Value;
use std::collections::BTreeMap;

/// Most candidates per argument.
pub const MAX_CANDIDATES: usize = 16;

/// One candidate value with the model's probability.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// Proposed value.
    pub value: Value,
    /// Unnormalised probability or weight (finite, >= 0).
    pub p: f64,
}

/// A structured question for the person.
#[derive(Debug, Clone, PartialEq)]
pub struct ChoiceCard {
    /// Tool id.
    pub tool: String,
    /// Argument name.
    pub param: String,
    /// Why the call was paused.
    pub reason: String,
    /// Options, most likely first, with normalised probabilities.
    pub options: Vec<(Value, f64)>,
}

/// What to do with the call.
#[derive(Debug, Clone, PartialEq)]
pub enum Dispatch {
    /// Run with these arguments.
    Run(Value),
    /// Pause and ask.
    Ask(ChoiceCard),
}

/// Normalised Shannon entropy in [0, 1] (0 = certain, 1 = uniform).
pub fn normalized_entropy(ps: &[f64]) -> f64 {
    if ps.len() <= 1 {
        return 0.0;
    }
    let sum: f64 = ps.iter().sum();
    if sum <= 0.0 {
        return 1.0;
    }
    let h: f64 = ps
        .iter()
        .filter(|p| **p > 0.0)
        .map(|p| {
            let q = p / sum;
            -q * q.log2()
        })
        .sum();
    h / (ps.len() as f64).log2()
}

/// Decides whether a call can run or must ask first.
///
/// `threshold` is the normalised entropy above which the call pauses (0.5 is a good
/// default).
pub fn decide(
    spec: &ToolSpec,
    args: &Value,
    candidates: &BTreeMap<String, Vec<Candidate>>,
    threshold: f64,
) -> Result<Dispatch> {
    if spec.side_effect == "readonly" {
        return Ok(Dispatch::Run(args.clone()));
    }
    let mut out = args.as_object().cloned().unwrap_or_default();
    let required: Vec<String> = spec
        .input_schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    for param in required {
        let cands = candidates.get(&param);
        let Some(cands) = cands.filter(|c| !c.is_empty()) else {
            if !out.contains_key(&param) {
                return Ok(Dispatch::Ask(ChoiceCard {
                    tool: spec.id(),
                    param,
                    reason: "required argument is missing".into(),
                    options: vec![],
                }));
            }
            continue;
        };
        if cands.len() > MAX_CANDIDATES {
            return Err(McpNxError::Limit("too many candidates".into()));
        }
        if cands.iter().any(|c| !c.p.is_finite() || c.p < 0.0) {
            return Err(McpNxError::Invalid(
                "candidate probabilities must be finite and >= 0".into(),
            ));
        }
        let sum: f64 = cands.iter().map(|c| c.p).sum();
        if sum <= 0.0 {
            return Err(McpNxError::Invalid(
                "candidate probabilities sum to zero".into(),
            ));
        }
        let mut opts: Vec<(Value, f64)> =
            cands.iter().map(|c| (c.value.clone(), c.p / sum)).collect();
        opts.sort_by(|a, b| b.1.total_cmp(&a.1));
        let ps: Vec<f64> = opts.iter().map(|o| o.1).collect();
        let h = normalized_entropy(&ps);
        if h > threshold || ps[0] < 0.8 {
            return Ok(Dispatch::Ask(ChoiceCard {
                tool: spec.id(),
                param,
                reason: format!(
                    "the model is unsure about this argument (entropy {h:.2}, top choice {:.0}%)",
                    ps[0] * 100.0
                ),
                options: opts,
            }));
        }
        out.insert(param, opts[0].0.clone());
    }
    Ok(Dispatch::Run(Value::Object(out)))
}
