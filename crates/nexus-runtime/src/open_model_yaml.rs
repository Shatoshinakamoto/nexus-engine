// =============================================================================
// File: crates/nexus-runtime/src/open_model_yaml.rs
// Purpose: NTI-117 parser/policy gate for open `model.yaml` Draft 1.0 files.
//          Extracts Hugging Face metadata & sampling hints while reporting
//          LM Studio Hub chains without ever fetching them automatically.
// Security: CWE-20 (strict field bounds), CWE-918 (no network calls / SSRF).
// Dependencies: serde, serde_json.
// =============================================================================

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelYamlInput {
    pub id: String,
    pub source_url: String,
    #[serde(default)]
    pub license_spdx: Option<String>,
    #[serde(default)]
    pub context_length: Option<u32>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub top_p: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelYamlAssessment {
    pub id: String,
    pub origin_kind: &'static str,
    pub auto_fetch_allowed: bool,
    pub license_notice: String,
    pub warnings: Vec<String>,
}

/// Evaluates an open `model.yaml` entry without issuing any outbound HTTP request.
pub fn assess_model_yaml(input: &ModelYamlInput) -> Result<ModelYamlAssessment, &'static str> {
    let id = input.id.trim();
    if id.is_empty() || id.len() > 160 {
        return Err("id must be 1..=160 chars");
    }
    let url = input.source_url.trim();
    if !url.starts_with("https://") {
        return Err("source_url must use https://");
    }
    if let Some(t) = input.temperature {
        if !t.is_finite() || !(0.0..=2.0).contains(&t) {
            return Err("temperature must be finite in 0.0..=2.0");
        }
    }
    if let Some(p) = input.top_p {
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err("top_p must be finite in 0.0..=1.0");
        }
    }
    let mut warnings = Vec::new();
    let (origin_kind, auto_fetch_allowed) = if url.starts_with("https://huggingface.co/") {
        ("huggingface", true)
    } else if url.starts_with("https://lmstudio.ai/") || url.starts_with("https://hub.lmstudio.ai/")
    {
        warnings.push(
            "LM Studio Hub chains are reported for visibility only and never auto-fetched (NTI-117)."
                .to_string(),
        );
        ("lm_studio_hub_chain", false)
    } else {
        warnings.push("Unrecognized origin; manual review required before download.".to_string());
        ("other_https", false)
    };
    let license_notice = input
        .license_spdx
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UNSPECIFIED — verify license before use")
        .to_string();
    Ok(ModelYamlAssessment {
        id: id.to_string(),
        origin_kind,
        auto_fetch_allowed,
        license_notice,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hf_allowed_lm_studio_hub_chain_reported_never_fetched() {
        let hf = assess_model_yaml(&ModelYamlInput {
            id: "qwen/qwen2.5-7b".into(),
            source_url: "https://huggingface.co/Qwen/Qwen2.5-7B-Instruct".into(),
            license_spdx: Some("Apache-2.0".into()),
            context_length: Some(32768),
            temperature: Some(0.2),
            top_p: Some(0.95),
        })
        .unwrap();
        assert_eq!(hf.origin_kind, "huggingface");
        assert!(hf.auto_fetch_allowed);

        let lms = assess_model_yaml(&ModelYamlInput {
            id: "hub/example".into(),
            source_url: "https://hub.lmstudio.ai/org/model".into(),
            license_spdx: None,
            context_length: None,
            temperature: None,
            top_p: None,
        })
        .unwrap();
        assert_eq!(lms.origin_kind, "lm_studio_hub_chain");
        assert!(!lms.auto_fetch_allowed);
        assert!(assess_model_yaml(&ModelYamlInput {
            id: "bad".into(),
            source_url: "http://example.com/m".into(),
            license_spdx: None,
            context_length: None,
            temperature: None,
            top_p: None,
        })
        .is_err());
    }
}
