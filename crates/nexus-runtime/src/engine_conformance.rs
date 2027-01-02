// =============================================================================
// File: crates/nexus-runtime/src/engine_conformance.rs
// Purpose: `ALR-4` pure-Rust Engine Protocol v1 conformance validator.
// Security: CWE-20 (Input Validation), CWE-400 (Bounded Capabilities).
// =============================================================================

//! `ALR-4` Engine Protocol v1 conformance validator.

use serde::{Deserialize, Serialize};

/// Maximum capabilities an engine may declare.
pub const MAX_ENGINE_CAPABILITIES: usize = 32;
/// Maximum length of `engine_id`.
pub const MAX_ENGINE_ID_LEN: usize = 64;

/// Engine Protocol v1 declaration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineProtocolV1Spec {
    pub protocol_version: String,
    pub engine_id: String,
    pub capabilities: Vec<String>,
    pub max_context_tokens: u32,
    pub supports_streaming: bool,
    pub supports_health_ping: bool,
    pub deterministic_errors: bool,
}

/// Conformance validation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub conformant: bool,
    pub engine_id: String,
    pub violations: Vec<String>,
}

fn is_valid_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// Validates an `EngineProtocolV1Spec` against `ALR-4` requirements.
pub fn validate_engine_conformance(spec: &EngineProtocolV1Spec) -> ConformanceReport {
    let mut violations = Vec::new();

    if spec.protocol_version != "1.0" && spec.protocol_version != "v1" {
        violations.push("protocol_version must be '1.0' or 'v1'".to_string());
    }

    if spec.engine_id.is_empty()
        || spec.engine_id.len() > MAX_ENGINE_ID_LEN
        || !spec.engine_id.chars().all(is_valid_id_char)
    {
        violations.push("engine_id must be 1..=64 ASCII [a-zA-Z0-9._-] chars".to_string());
    }

    if spec.capabilities.is_empty() || spec.capabilities.len() > MAX_ENGINE_CAPABILITIES {
        violations.push(format!(
            "capabilities must contain 1..={} entries",
            MAX_ENGINE_CAPABILITIES
        ));
    } else if spec
        .capabilities
        .iter()
        .any(|c| c.is_empty() || c.len() > 64 || !c.chars().all(is_valid_id_char))
    {
        violations.push("each capability must be 1..=64 ASCII [a-zA-Z0-9._-] chars".to_string());
    }

    if spec.max_context_tokens == 0 {
        violations.push("max_context_tokens must be > 0".to_string());
    }

    if !spec.supports_health_ping {
        violations.push("ALR-4 requires supports_health_ping == true".to_string());
    }

    if !spec.deterministic_errors {
        violations.push("ALR-4 requires deterministic_errors == true".to_string());
    }

    ConformanceReport {
        conformant: violations.is_empty(),
        engine_id: spec.engine_id.clone(),
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec() -> EngineProtocolV1Spec {
        EngineProtocolV1Spec {
            protocol_version: "1.0".to_string(),
            engine_id: "nexus-native-v1".to_string(),
            capabilities: vec!["chat".to_string(), "embeddings".to_string()],
            max_context_tokens: 8192,
            supports_streaming: true,
            supports_health_ping: true,
            deterministic_errors: true,
        }
    }

    #[test]
    fn valid_spec_is_conformant() {
        let rep = validate_engine_conformance(&valid_spec());
        assert!(rep.conformant);
        assert!(rep.violations.is_empty());
    }

    #[test]
    fn invalid_version_and_missing_ping_fail() {
        let mut spec = valid_spec();
        spec.protocol_version = "0.9".to_string();
        spec.supports_health_ping = false;
        let rep = validate_engine_conformance(&spec);
        assert!(!rep.conformant);
        assert_eq!(rep.violations.len(), 2);
    }

    #[test]
    fn empty_capabilities_fails() {
        let mut spec = valid_spec();
        spec.capabilities.clear();
        let rep = validate_engine_conformance(&spec);
        assert!(!rep.conformant);
    }
}
