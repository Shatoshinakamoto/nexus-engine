// =============================================================================
// File: crates/nexus-runtime/src/pack_llms_txt.rs
// Purpose: Embedded offline version-pinned `llms.txt` cheatsheets per Starter
//          Pack plus affected-test-only DAG mapper for `SPEC2PROJ` (borrowed
//          from `anomalyco/blood` agent-verification-loop research, 7K14OLdGvu8).
// Security controls:
//   - Offline-only static strings (zero network fetch, zero prompt bloat).
//   - Deterministic path-to-crate mapping without shell execution (CWE-78).
// Dependencies: `crate::spec_to_project::SpecTask`, `serde` (workspace pins).
// =============================================================================

//! Offline `llms.txt` cheatsheets and affected-test DAG mapper (`7K14OLdGvu8`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::spec_to_project::SpecTask;

/// Compact offline cheatsheet entry pinned to a Starter Pack ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PackLlmsSheet {
    pub pack_id: &'static str,
    pub version_pin: &'static str,
    pub llms_txt: &'static str,
}

const SHEETS: &[PackLlmsSheet] = &[
    PackLlmsSheet {
        pack_id: "pack-polyglot-dev",
        version_pin: "2026-12-30",
        llms_txt: "# pack-polyglot-dev\n- Rust: edition 2021, clippy -D warnings, cargo test -p <crate> --lib\n- Go: gofmt, go vet, go test ./internal/...\n- TS: tsc --noEmit, strict CSP, no innerHTML\n",
    },
    PackLlmsSheet {
        pack_id: "pack-cad-3dprint",
        version_pin: "2026-12-30",
        llms_txt: "# pack-cad-3dprint (DRAFT ONLY)\n- Exports: OBJ/STL/STEP/DXF via spatial_cad_export\n- Always display PE draft disclaimer (rubric cap 3/10 without banner)\n",
    },
    PackLlmsSheet {
        pack_id: "pack-gamedev-ue5",
        version_pin: "2026-12-30",
        llms_txt: "# pack-gamedev-ue5\n- Validate bridge schemas via spatial_engine_bridges before emitting UE5/Unity/Blender payloads\n",
    },
    PackLlmsSheet {
        pack_id: "pack-security-audit",
        version_pin: "2026-12-30",
        llms_txt: "# pack-security-audit\n- Authorized defensive testing only\n- Run mcp_poison_canary on untrusted MCP outputs (OWASP LLM06)\n- Require 2-of-n MPA receipts for weights/code export\n",
    },
];

/// Returns all compiled-in offline `llms.txt` cheatsheets.
#[must_use]
pub fn all_pack_llms_sheets() -> &'static [PackLlmsSheet] {
    SHEETS
}

/// Looks up one offline cheatsheet by Starter Pack ID.
#[must_use]
pub fn pack_llms_sheet(pack_id: &str) -> Option<&'static PackLlmsSheet> {
    SHEETS.iter().find(|s| s.pack_id == pack_id)
}

/// Planned minimal test targets for a set of changed files (`blood test` pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedTestPlan {
    pub cargo_crates: Vec<String>,
    pub go_packages: Vec<String>,
    pub frontend_tsc: bool,
    pub requires_inventory_check: bool,
}

/// Maps `SPEC2PROJ` task `owned_files` deterministically to affected test targets
/// so agent retry loops re-run only packages whose inputs changed.
#[must_use]
pub fn plan_affected_tests(tasks: &[SpecTask]) -> AffectedTestPlan {
    let mut cargo_crates = BTreeSet::new();
    let mut go_packages = BTreeSet::new();
    let mut frontend_tsc = false;
    let mut requires_inventory_check = false;

    for task in tasks {
        for raw in &task.owned_files {
            let norm = raw.replace('\\', "/");
            if let Some(rest) = norm.strip_prefix("crates/") {
                if let Some(krate) = rest.split('/').next().filter(|s| !s.is_empty()) {
                    cargo_crates.insert(krate.to_string());
                }
            } else if norm.starts_with("claude-ui/") {
                frontend_tsc = true;
            } else if norm.starts_with("docs/") {
                requires_inventory_check = true;
            } else if let Some(rest) = norm.strip_prefix("P2P-AI-Gateways/Go/internal/") {
                if let Some(pkg) = rest.split('/').next().filter(|s| !s.is_empty()) {
                    go_packages.insert(format!("./internal/{pkg}"));
                }
            }
        }
    }

    AffectedTestPlan {
        cargo_crates: cargo_crates.into_iter().collect(),
        go_packages: go_packages.into_iter().collect(),
        frontend_tsc,
        requires_inventory_check,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_owned_files_to_minimal_affected_targets() {
        assert!(pack_llms_sheet("pack-polyglot-dev").is_some());
        let tasks = vec![
            SpecTask {
                id: "rt".into(),
                depends_on: vec![],
                owned_files: vec!["crates/nexus-runtime/src/anomaly_audit.rs".into()],
            },
            SpecTask {
                id: "ui".into(),
                depends_on: vec!["rt".into()],
                owned_files: vec![
                    "claude-ui/src/views/Research.tsx".into(),
                    "docs/features/batch630.md".into(),
                ],
            },
        ];
        let plan = plan_affected_tests(&tasks);
        assert_eq!(plan.cargo_crates, vec!["nexus-runtime"]);
        assert!(plan.frontend_tsc);
        assert!(plan.requires_inventory_check);
        assert!(plan.go_packages.is_empty());
    }
}
