// =============================================================================
// File: crates/nexus-proxy/src/engine_registry.rs
// Purpose: ALR-2 — N registered model engines (loopback-only URLs by default,
//          label, optional bearer token, and model-name routing while keeping
//          legacy Ollama and native runtime routing intact).
// Security references: NIST SP 800-53 SC-7 / AC-3, OWASP ASVS V5/V13,
//                      CWE-20, CWE-532, CWE-918.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One registered inference engine endpoint (`ALR-2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredEngine {
    pub label: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
}

impl std::fmt::Debug for RegisteredEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredEngine")
            .field("label", &self.label)
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("models", &self.models)
            .finish()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EngineRegistry {
    engines: Vec<RegisteredEngine>,
}

/// Validates an engine URL as HTTP(S) without credentials/query/fragment, loopback-only unless remote allowed (CWE-918).
pub fn validate_engine_url(raw_url: &str, allow_remote: bool) -> Result<(), String> {
    let parsed =
        reqwest::Url::parse(raw_url.trim()).map_err(|_| "invalid engine URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("engine URL must be HTTP(S) without credentials, query, or fragment".into());
    }
    if !allow_remote {
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
        if !is_loopback {
            return Err(
                "engine URL must target loopback unless remote is explicitly allowed".into(),
            );
        }
    }
    Ok(())
}

impl EngineRegistry {
    pub fn new(engines: Vec<RegisteredEngine>, allow_remote: bool) -> Result<Self, String> {
        let mut labels = BTreeSet::new();
        for eng in &engines {
            let lbl = eng.label.trim();
            if lbl.is_empty() || lbl.len() > 64 {
                return Err("engine label must be 1..=64 bytes".into());
            }
            if !labels.insert(lbl.to_string()) {
                return Err(format!("duplicate engine label: {lbl}"));
            }
            validate_engine_url(&eng.url, allow_remote)?;
        }
        Ok(Self { engines })
    }

    pub fn engines(&self) -> &[RegisteredEngine] {
        &self.engines
    }

    /// Loads and validates `NEXUS_REGISTERED_ENGINES` (operator-configured JSON array).
    /// Returns `Ok(None)` when unset or blank; fails closed on invalid JSON, duplicate labels, or SSRF URLs.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Ok(raw) = std::env::var("NEXUS_REGISTERED_ENGINES") else {
            return Ok(None);
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let allow_remote = std::env::var("NEXUS_ALLOW_REMOTE_OLLAMA")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let engines: Vec<RegisteredEngine> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid NEXUS_REGISTERED_ENGINES JSON: {e}"))?;
        if engines.len() > 64 {
            return Err("NEXUS_REGISTERED_ENGINES exceeds 64-engine cap".into());
        }
        Self::new(engines, allow_remote).map(Some)
    }

    /// Routes a requested model name to the first registered engine advertising it.
    pub fn route_model(&self, model: &str) -> Option<&RegisteredEngine> {
        let target = model.trim();
        if target.is_empty() {
            return None;
        }
        self.engines
            .iter()
            .find(|eng| eng.models.iter().any(|m| m.trim() == target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alr2_registry_validates_loopback_redacts_tokens_and_routes_by_model() {
        let eng_a = RegisteredEngine {
            label: "ollama-local".into(),
            url: "http://127.0.0.1:11434".into(),
            token: Some("secret-tok-1".into()),
            models: vec!["qwen2.5:7b".into()],
        };
        let eng_b = RegisteredEngine {
            label: "nexus-runtime".into(),
            url: "http://127.0.0.1:11436".into(),
            token: None,
            models: vec!["nexus-3b.nexus".into()],
        };
        let reg = EngineRegistry::new(vec![eng_a, eng_b], false).expect("valid registry");
        assert_eq!(
            reg.route_model("nexus-3b.nexus").map(|e| e.label.as_str()),
            Some("nexus-runtime")
        );
        assert_eq!(reg.route_model("unknown"), None);
        let dbg = format!("{:?}", reg.engines()[0]);
        assert!(!dbg.contains("secret-tok-1"));
        assert!(dbg.contains("[REDACTED]"));

        // Off-box SSRF URL refused by default.
        let remote = RegisteredEngine {
            label: "remote".into(),
            url: "http://169.254.169.254/latest".into(),
            token: None,
            models: vec![],
        };
        assert!(EngineRegistry::new(vec![remote], false).is_err());
    }
}
