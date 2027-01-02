// =============================================================================
// File: crates/nexus-runtime/src/heretic_adapter.rs
// Purpose: Opt-in, default-first-when-consented arm's-length CLI adapter
//          descriptor for p-e-w/heretic (AGPL-3.0-or-later) coexisting with
//          clean-room Rust `direction_ablate.rs` (ABLT-01..05).
// License boundary: NEVER link or vendor AGPL-3.0 Heretic Python source into
//   MIT/Apache-2.0 NEXUS crates. Runs only as an external sandboxed CLI
//   subprocess after explicit AGPL-3.0 + dual-use consent (`CCR-2`, `CCR-6`).
// Security controls (CWE-20, CWE-78, CWE-862; NIST CM-7/SI-10).
// =============================================================================

//! Opt-in arm's-length descriptor & command-args builder for `p-e-w/heretic` (`AGPL-3.0`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize)]
pub struct HereticDescriptor {
    pub id: &'static str,
    pub repo_url: &'static str,
    pub license_spdx: &'static str,
    pub default_enabled: bool,
    pub silent_download_allowed: bool,
    pub arms_length_cli_only: bool,
    pub requires_agpl_consent: bool,
    pub native_fallback: &'static str,
    pub recommended_default_when_consented: bool,
}

#[must_use]
pub fn default_heretic_descriptor() -> HereticDescriptor {
    HereticDescriptor {
        id: "heretic-cli-agpl",
        repo_url: "https://github.com/p-e-w/heretic",
        license_spdx: "AGPL-3.0-or-later",
        default_enabled: false,
        silent_download_allowed: false,
        arms_length_cli_only: true,
        requires_agpl_consent: true,
        native_fallback: "direction_ablate.rs (ABLT-01..05 clean-room MIT/Apache-2.0)",
        recommended_default_when_consented: true,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HereticPlanRequest {
    pub model_ref: String,
    pub agpl_consent_accepted: bool,
    pub dual_use_acknowledged: bool,
    pub sandboxed: bool,
}

#[derive(Debug, Error)]
pub enum HereticError {
    #[error("{0}")]
    Rejected(&'static str),
}

fn safe_model_ref(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 160
        && !t.contains("..")
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.:".contains(&b))
}

/// Validates consent/sandbox and builds safe argv vector (never a shell string, `CWE-78`).
pub fn build_heretic_argv(req: &HereticPlanRequest) -> Result<Vec<String>, HereticError> {
    if !req.agpl_consent_accepted {
        return Err(HereticError::Rejected(
            "explicit AGPL-3.0-or-later consent required before invoking external heretic CLI",
        ));
    }
    if !req.dual_use_acknowledged {
        return Err(HereticError::Rejected(
            "explicit dual-use research acknowledgement required",
        ));
    }
    if !req.sandboxed {
        return Err(HereticError::Rejected(
            "external heretic CLI must execute inside an isolated sandbox (CCR-6)",
        ));
    }
    if !safe_model_ref(&req.model_ref) {
        return Err(HereticError::Rejected(
            "invalid model_ref (allow-listed ASCII chars only, no '..')",
        ));
    }
    Ok(vec!["heretic".into(), req.model_ref.trim().into()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_agpl_consent_sandbox_and_safe_argv() {
        let d = default_heretic_descriptor();
        assert!(!d.default_enabled && !d.silent_download_allowed && d.arms_length_cli_only);
        assert!(build_heretic_argv(&HereticPlanRequest {
            model_ref: "Qwen/Qwen3-4B".into(),
            agpl_consent_accepted: false,
            dual_use_acknowledged: true,
            sandboxed: true,
        })
        .is_err());
        assert!(build_heretic_argv(&HereticPlanRequest {
            model_ref: "Qwen/Qwen3-4B; rm -rf /".into(),
            agpl_consent_accepted: true,
            dual_use_acknowledged: true,
            sandboxed: true,
        })
        .is_err());
        assert_eq!(
            build_heretic_argv(&HereticPlanRequest {
                model_ref: "Qwen/Qwen3-4B-Instruct-2507".into(),
                agpl_consent_accepted: true,
                dual_use_acknowledged: true,
                sandboxed: true,
            })
            .unwrap(),
            vec!["heretic", "Qwen/Qwen3-4B-Instruct-2507"]
        );
    }
}
