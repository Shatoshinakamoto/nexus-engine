//! Granular UACL (User Administration Control Level) Master Gateway Opt-In Policy
//! for `nexus-engine` (MCP toolkits, sandbox, out-of-sandbox, model architectures,
//! decentralized public diagnostics scraping, and Master Gateway admin scopes).
//!
//! Security: deny-by-default opt-in scopes for gateway admin access (NIST SP 800-53 AC-3 / AC-6, OWASP ASVS V4); pure data, no I/O.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const OPT_IN_ALL_WARNING: &str = "WARNING (NOT RECOMMENDED): Opt-In All grants Master Gateway access to out-of-sandbox host operations, sandbox network egress, and master_admin_apply. Prefer enabling individual UACL scopes.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UaclScope {
    McpToolkitRead,
    McpToolkitExec,
    SandboxExec,
    SandboxFsRead,
    SandboxFsWrite,
    SandboxNetEgress,
    OutOfSandboxFsRead,
    OutOfSandboxFsWrite,
    OutOfSandboxProcessExec,
    ModelInference,
    ModelWeightsMetadata,
    ModelArchTernary,
    ModelArchMamba,
    ModelArchMoe,
    ModelArchDiffusion,
    ModelArchOmni,
    DiagnosticsTelemetryPublic,
    DiagnosticsBenchmarksPublic,
    DiagnosticsDebugRedactedPublic,
    MasterAdminObserve,
    MasterAdminPropose,
    MasterAdminApply,
}

impl UaclScope {
    pub const ALL: &'static [UaclScope] = &[
        Self::McpToolkitRead,
        Self::McpToolkitExec,
        Self::SandboxExec,
        Self::SandboxFsRead,
        Self::SandboxFsWrite,
        Self::SandboxNetEgress,
        Self::OutOfSandboxFsRead,
        Self::OutOfSandboxFsWrite,
        Self::OutOfSandboxProcessExec,
        Self::ModelInference,
        Self::ModelWeightsMetadata,
        Self::ModelArchTernary,
        Self::ModelArchMamba,
        Self::ModelArchMoe,
        Self::ModelArchDiffusion,
        Self::ModelArchOmni,
        Self::DiagnosticsTelemetryPublic,
        Self::DiagnosticsBenchmarksPublic,
        Self::DiagnosticsDebugRedactedPublic,
        Self::MasterAdminObserve,
        Self::MasterAdminPropose,
        Self::MasterAdminApply,
    ];
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UaclOptInPolicy {
    pub granted: BTreeSet<UaclScope>,
    /// Fine-grained per-scope allow-list: scope -> {"service:metric_or_feature", ...}.
    pub fine_grained: BTreeMap<UaclScope, BTreeSet<String>>,
    pub warnings: Vec<String>,
}

impl UaclOptInPolicy {
    pub fn grant(&mut self, scope: UaclScope) {
        self.granted.insert(scope);
    }

    pub fn grant_resource(&mut self, scope: UaclScope, service: &str, metric_or_feature: &str) {
        self.granted.insert(scope);
        self.fine_grained
            .entry(scope)
            .or_default()
            .insert(format!("{service}:{metric_or_feature}"));
    }

    pub fn revoke(&mut self, scope: UaclScope) {
        self.granted.remove(&scope);
        self.fine_grained.remove(&scope);
    }

    pub fn is_allowed(&self, scope: UaclScope) -> bool {
        self.granted.contains(&scope)
    }

    pub fn is_resource_allowed(
        &self,
        scope: UaclScope,
        service: &str,
        metric_or_feature: &str,
    ) -> bool {
        if !self.is_allowed(scope) {
            return false;
        }
        let Some(rules) = self.fine_grained.get(&scope) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        rules.contains(&format!("{service}:{metric_or_feature}"))
            || rules.contains(&format!("{service}:*"))
            || rules.contains(&format!("*:{metric_or_feature}"))
    }

    /// Convenience "Opt-In All" preset with mandatory NOT RECOMMENDED warning banner.
    pub fn opt_in_all_not_recommended() -> Self {
        Self {
            granted: UaclScope::ALL.iter().copied().collect(),
            fine_grained: BTreeMap::new(),
            warnings: vec![OPT_IN_ALL_WARNING.to_string()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uacl_is_deny_by_default_and_opt_in_all_carries_warning() {
        let mut p = UaclOptInPolicy::default();
        assert!(!p.is_allowed(UaclScope::OutOfSandboxProcessExec));
        p.grant_resource(
            UaclScope::DiagnosticsBenchmarksPublic,
            "nexus-engine",
            "tok_per_sec",
        );
        assert!(p.is_resource_allowed(
            UaclScope::DiagnosticsBenchmarksPublic,
            "nexus-engine",
            "tok_per_sec"
        ));
        assert!(!p.is_resource_allowed(
            UaclScope::DiagnosticsBenchmarksPublic,
            "nexus-engine",
            "vram_dump"
        ));
        assert!(!p.is_allowed(UaclScope::MasterAdminApply));

        let all = UaclOptInPolicy::opt_in_all_not_recommended();
        assert_eq!(all.granted.len(), UaclScope::ALL.len());
        assert!(all.warnings[0].contains("NOT RECOMMENDED"));
    }
}
