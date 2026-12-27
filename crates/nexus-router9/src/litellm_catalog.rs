//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-router9/src/litellm_catalog.rs
// Purpose: ECO-REF-03 (Section A-6) — read-only bounded importer for LiteLLM's
//          MIT-licensed `model_prices_and_context_window.json` metadata schema.
//          Extracts finite non-negative token pricing and context limits only;
//          ignores unknown/enterprise keys and never performs network requests.
// Security Controls (CWE-20, CWE-400, CWE-754):
//   - Hard 16 MiB input cap, max 10,000 parsed models, rejects non-finite or
//     negative prices, skips `sample_spec` template entries.
// Dependencies: `serde`, `serde_json`.
// =============================================================================

//! Bounded MIT-schema LiteLLM model-price & context-window metadata importer (`ECO-REF-03`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Maximum input JSON bytes accepted (`CWE-400`).
pub const MAX_LITELLM_CATALOG_BYTES: usize = 16 * 1024 * 1024;
/// Maximum model records accepted (`CWE-400`).
pub const MAX_LITELLM_MODELS: usize = 10_000;

/// Normalized pricing & context metadata extracted from one LiteLLM JSON entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LitellmModelSpec {
    pub model: String,
    pub litellm_provider: Option<String>,
    pub mode: Option<String>,
    pub max_input_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
    pub input_cost_per_token: Option<f64>,
    pub output_cost_per_token: Option<f64>,
}

fn opt_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<u64> {
    obj.get(key)
        .and_then(|v| v.as_u64())
        .filter(|&n| n <= 100_000_000)
}

fn opt_nonneg_finite(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<f64>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(num) = val.as_f64() else {
        return Err(format!("field '{key}' must be numeric"));
    };
    if !num.is_finite() || num < 0.0 || num > 1.0 {
        return Err(format!("field '{key}' must be finite in [0.0, 1.0]"));
    }
    Ok(Some(num))
}

fn opt_clean_str(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .map(str::to_string)
}

/// Parses a LiteLLM `model_prices_and_context_window.json` payload into a deterministic sorted map.
pub fn parse_litellm_catalog_json(raw: &str) -> Result<BTreeMap<String, LitellmModelSpec>, String> {
    if raw.len() > MAX_LITELLM_CATALOG_BYTES {
        return Err("litellm catalog exceeds 16 MiB cap".into());
    }
    let root: Value =
        serde_json::from_str(raw).map_err(|_| "invalid litellm catalog JSON".to_string())?;
    let Some(map) = root.as_object() else {
        return Err("litellm catalog root must be a JSON object".into());
    };
    let mut out = BTreeMap::new();
    for (name, val) in map {
        if name == "sample_spec" {
            continue;
        }
        if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return Err("invalid model key in litellm catalog".into());
        }
        if out.len() >= MAX_LITELLM_MODELS {
            return Err("litellm catalog exceeds model count cap".into());
        }
        let Some(obj) = val.as_object() else {
            return Err(format!("entry '{name}' must be a JSON object"));
        };
        let input_cost_per_token = opt_nonneg_finite(obj, "input_cost_per_token")?;
        let output_cost_per_token = opt_nonneg_finite(obj, "output_cost_per_token")?;
        let max_input_tokens =
            opt_u64(obj, "max_input_tokens").or_else(|| opt_u64(obj, "max_tokens"));
        let max_output_tokens = opt_u64(obj, "max_output_tokens");
        out.insert(
            name.clone(),
            LitellmModelSpec {
                model: name.clone(),
                litellm_provider: opt_clean_str(obj, "litellm_provider"),
                mode: opt_clean_str(obj, "mode"),
                max_input_tokens,
                max_output_tokens,
                input_cost_per_token,
                output_cost_per_token,
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mit_litellm_entries_and_ignores_sample_spec() {
        let raw = r#"{
          "sample_spec": { "max_tokens": 0 },
          "openai/gpt-4o-mini": {
            "litellm_provider": "openai",
            "mode": "chat",
            "max_input_tokens": 128000,
            "max_output_tokens": 16384,
            "input_cost_per_token": 0.00000015,
            "output_cost_per_token": 0.0000006,
            "enterprise_only_ignored": true
          },
          "ollama/llama3": {
            "litellm_provider": "ollama",
            "max_tokens": 8192
          }
        }"#;
        let parsed = parse_litellm_catalog_json(raw).expect("valid catalog");
        assert_eq!(parsed.len(), 2);
        let gpt = &parsed["openai/gpt-4o-mini"];
        assert_eq!(gpt.max_input_tokens, Some(128000));
        assert_eq!(gpt.max_output_tokens, Some(16384));
        assert_eq!(gpt.input_cost_per_token, Some(0.00000015));
        assert_eq!(parsed["ollama/llama3"].max_input_tokens, Some(8192));
    }

    #[test]
    fn rejects_negative_pricing_and_non_object_root() {
        assert!(parse_litellm_catalog_json("[]").is_err());
        let bad = r#"{"m":{"input_cost_per_token":-0.01}}"#;
        assert!(parse_litellm_catalog_json(bad).is_err());
        let huge = r#"{"m":{"input_cost_per_token":99.0}}"#;
        assert!(parse_litellm_catalog_json(huge).is_err());
    }
}
