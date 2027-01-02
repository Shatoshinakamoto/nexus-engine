// =============================================================================
// File: crates/nexus-runtime/src/rattle_contract.rs
// Purpose: Rattle-inspired (`anthropics/rattle`) formal pre/post-condition
//          contract descriptor validator for critical math/security/protocol
//          leaves (no arbitrary code execution).
// Security controls:
//   - CWE-20 / CWE-22 / CWE-400: bounds clause counts/lengths, rejects control
//     chars and traversal segments.
//   - NIST SP 800-53 SA-11 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Rattle-style `requires`/`ensures` leaf invariant descriptor validator.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum `requires` or `ensures` clauses per descriptor.
pub const MAX_CLAUSES: usize = 32;
/// Maximum byte length of a single invariant expression.
pub const MAX_CLAUSE_BYTES: usize = 256;

/// Errors returned for incomplete or unsafe contract specs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RattleContractError {
    #[error("invalid formal contract descriptor")]
    InvalidSpec,
}

/// Formal contract metadata attached to one leaf function or module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RattleContractSpec {
    pub module_path: String,
    pub function: String,
    pub requires: Vec<String>,
    pub ensures: Vec<String>,
    pub proof_kind: String,
    pub witness_ref: String,
}

fn safe_text(s: &str, max_len: usize) -> bool {
    let t = s.trim();
    !t.is_empty() && t.len() <= max_len && !t.chars().any(char::is_control)
}

/// Validates a Rattle-style leaf contract descriptor fail-closed.
pub fn validate_rattle_contract(spec: &RattleContractSpec) -> Result<(), RattleContractError> {
    if !safe_text(&spec.module_path, 160)
        || spec.module_path.contains("..")
        || !safe_text(&spec.function, 128)
    {
        return Err(RattleContractError::InvalidSpec);
    }
    if spec.requires.is_empty()
        || spec.requires.len() > MAX_CLAUSES
        || spec.ensures.is_empty()
        || spec.ensures.len() > MAX_CLAUSES
    {
        return Err(RattleContractError::InvalidSpec);
    }
    if !spec.requires.iter().all(|c| safe_text(c, MAX_CLAUSE_BYTES))
        || !spec.ensures.iter().all(|c| safe_text(c, MAX_CLAUSE_BYTES))
    {
        return Err(RattleContractError::InvalidSpec);
    }
    match spec.proof_kind.trim().to_ascii_lowercase().as_str() {
        "property_test" | "unit_vector" | "fuzz_target" | "formal_proof" => {}
        _ => return Err(RattleContractError::InvalidSpec),
    }
    if !safe_text(&spec.witness_ref, 200) || spec.witness_ref.contains("..") {
        return Err(RattleContractError::InvalidSpec);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rattle_leaf_descriptor() {
        let ok = RattleContractSpec {
            module_path: "crates/nexus-runtime/src/mpa_export_gate.rs".into(),
            function: "verify_mpa_export".into(),
            requires: vec!["required_count >= 2".into()],
            ensures: vec!["valid_approver_ids.len() >= required_count".into()],
            proof_kind: "unit_vector".into(),
            witness_ref: "mpa_export_gate::tests::enforces_quorum_dedup_and_asset_class_separation"
                .into(),
        };
        assert!(validate_rattle_contract(&ok).is_ok());

        let mut bad = ok.clone();
        bad.proof_kind = "none".into();
        assert_eq!(
            validate_rattle_contract(&bad),
            Err(RattleContractError::InvalidSpec)
        );

        let mut trav = ok;
        trav.module_path = "../secret.rs".into();
        assert_eq!(
            validate_rattle_contract(&trav),
            Err(RattleContractError::InvalidSpec)
        );
    }
}
