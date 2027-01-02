// =============================================================================
// File: crates/nexus-runtime/src/pack_llms_txt.rs
// Purpose: Embedded offline version-pinned `llms.txt` cheatsheets for ALL 10
//          domain starter packs plus affected-test-only DAG mapper for
//          `SPEC2PROJ` (borrowed from `anomalyco/blood` agent-verification-loop
//          research, 7K14OLdGvu8; full 10/10 parity with domain_packs.rs).
// Security controls:
//   - Offline-only static strings (zero network fetch, zero prompt bloat).
//   - Deterministic path-to-crate mapping without shell execution (CWE-78).
//   - NIST SP 800-53 CM-7 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `crate::spec_to_project::SpecTask`, `serde` (workspace pins).
// =============================================================================

//! Offline `llms.txt` cheatsheets (10/10 packs) and affected-test DAG mapper.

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

const PIN_DATE: &str = "2026-12-30";

const SHEETS: &[PackLlmsSheet] = &[
    PackLlmsSheet {
        pack_id: "pack-polyglot-dev",
        version_pin: PIN_DATE,
        llms_txt: "# pack-polyglot-dev\n- Rust: edition 2021, clippy -D warnings, cargo test -p <crate> --lib\n- Go: gofmt, go vet, go test ./internal/...\n- TS: tsc --noEmit, strict CSP, no innerHTML\n- C/C++: optional dev-check ftlc; release MUST use clang/gcc/msvc\n- Blood: experimental opt-in (review blood lint --fix diffs, #4980)\n",
    },
    PackLlmsSheet {
        pack_id: "pack-security-audit",
        version_pin: PIN_DATE,
        llms_txt: "# pack-security-audit\n- Authorized defensive testing only\n- Run POST /v1/nexus/security/mcp-poison-scan on untrusted MCP outputs (OWASP LLM06)\n- Require 2-of-n MPA receipts (/v1/nexus/security/mpa-verify) before Tier-1 exports\n",
    },
    PackLlmsSheet {
        pack_id: "pack-cad-3dprint",
        version_pin: PIN_DATE,
        llms_txt: "# pack-cad-3dprint (DRAFT ONLY)\n- Exports: OBJ/STL/STEP/DXF via spatial_cad_export\n- Always display PE draft disclaimer (rubric cap 3/10 without banner)\n",
    },
    PackLlmsSheet {
        pack_id: "pack-blender-vfx",
        version_pin: PIN_DATE,
        llms_txt: "# pack-blender-vfx\n- Invoke cad-blender-cli opt-in MCP in sandboxed headless mode; validate mesh bounds before export\n",
    },
    PackLlmsSheet {
        pack_id: "pack-gamedev-ue5",
        version_pin: PIN_DATE,
        llms_txt: "# pack-gamedev-ue5 (DRAFT ONLY)\n- Validate bridge schemas via spatial_engine_bridges before emitting UE5/Unity/Godot payloads\n",
    },
    PackLlmsSheet {
        pack_id: "pack-audio-music",
        version_pin: PIN_DATE,
        llms_txt: "# pack-audio-music\n- Resample audio inputs to 16 kHz mono WAV; bound duration/size before inference\n",
    },
    PackLlmsSheet {
        pack_id: "pack-video-design",
        version_pin: PIN_DATE,
        llms_txt: "# pack-video-design\n- Keep design UI rendering XSS-safe (textContent/createElement, strict CSP default-src 'self')\n",
    },
    PackLlmsSheet {
        pack_id: "pack-data-research",
        version_pin: PIN_DATE,
        llms_txt: "# pack-data-research\n- Use read-only SQL MCPs; keep retrieval MRR, regression MAE, and judge MAE strictly separated\n",
    },
    PackLlmsSheet {
        pack_id: "pack-docs-architecture",
        version_pin: PIN_DATE,
        llms_txt: "# pack-docs-architecture\n- Keep 7 required sections + CWE/NIST/OWASP citations in docs/features/*.md (T1-F20-02)\n- Run master-roadmap-inventory.py --check and coverage-audit.py --check\n",
    },
    PackLlmsSheet {
        pack_id: "pack-ml-finetune",
        version_pin: PIN_DATE,
        llms_txt: "# pack-ml-finetune\n- Allow SafeTensors/GGUF/NXM/NXDB/NXU only (block pickle .pt/.bin/.pkl)\n- Gate SFT/distillation via nexus-bench distill-gate and anti-goodhart-gate\n",
    },
];

/// Returns all 10 compiled-in offline `llms.txt` cheatsheets.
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
    fn covers_all_ten_domain_starter_packs_and_maps_targets() {
        let packs = crate::domain_packs::default_domain_packs();
        assert_eq!(all_pack_llms_sheets().len(), packs.len());
        for p in packs {
            let sheet = pack_llms_sheet(p.id).expect("missing llms.txt sheet");
            assert!(!sheet.llms_txt.is_empty());
            assert!(!sheet.version_pin.is_empty());
        }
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
                    "docs/features/batch631.md".into(),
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
