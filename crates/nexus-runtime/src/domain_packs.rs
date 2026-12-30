// =============================================================================
// File: crates/nexus-runtime/src/domain_packs.rs
// Purpose: Declarative 8-domain × 5-hardware starter pack registry (`U42`,
//          `PACK-02`) grounded in `default_native_mcp_catalog()`.
// Inputs / trust boundaries: Pack lookups and hardware memory queries are
//          validated against the compiled-in allow-list.
// Security controls:
//   - CCR-2 (settings parity, deny-by-default): every pack has
//     `default_enabled = false` and `silent_download_allowed = false`.
//   - CCR-6 / PE disclaimer: CAD & UE5 blueprint packs flag
//     `requires_draft_banner = true`.
//   - CWE-20 (input validation): integer VRAM checks reject zero/overflow.
//   - NIST SP 800-53 CM-7; OWASP ASVS L2 V4.1.
// Dependencies: `crate::native_mcp_registry`, `serde` (workspace pins only).
// =============================================================================

//! Declarative domain starter packs (`U42`, `PACK-02`).

use serde::{Deserialize, Serialize};

/// Supported hardware target tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareProfile {
    NvidiaCuda,
    AmdRocmVulkanDml,
    AppleMetalMlx,
    IntelXpuOpenvino,
    CpuLowRam,
}

/// All five hardware tiers supported across starter packs.
pub const ALL_HARDWARE_PROFILES: &[HardwareProfile] = &[
    HardwareProfile::NvidiaCuda,
    HardwareProfile::AmdRocmVulkanDml,
    HardwareProfile::AppleMetalMlx,
    HardwareProfile::IntelXpuOpenvino,
    HardwareProfile::CpuLowRam,
];

/// Declarative definition of one starter pack. Never bundles restricted weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainPack {
    pub id: &'static str,
    pub title: &'static str,
    pub default_enabled: bool,
    pub silent_download_allowed: bool,
    pub requires_draft_banner: bool,
    pub opt_in_mcp_ids: &'static [&'static str],
    pub model_role_slots: &'static [&'static str],
    pub supported_hardware: &'static [HardwareProfile],
}

static PACKS: &[DomainPack] = &[
    DomainPack {
        id: "pack-polyglot-dev",
        title: "Polyglot Software, Systems, OS & Networking",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: false,
        opt_in_mcp_ids: &[
            "core-fs",
            "core-git-github",
            "code-intel-pack",
            "docs-context7",
            "security-semgrep",
            "sandbox-exec-e2b",
        ],
        model_role_slots: &["coder", "fast-router", "reviewer-judge", "embeddings"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-security-audit",
        title: "Authorized Security Audit & Kernel Patch Lab",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: false,
        opt_in_mcp_ids: &[
            "security-semgrep",
            "infra-containers-ro",
            "sandbox-exec-e2b",
        ],
        model_role_slots: &["reasoning-audit", "coder", "cross-family-judge"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-cad-3dprint",
        title: "AutoCAD, Parametric CAD & 3D Printing",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: true,
        opt_in_mcp_ids: &["cad-3dcraft-rust", "core-fs"],
        model_role_slots: &["spatial-cad-coder", "vision", "parametric-critic"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-blender-vfx",
        title: "Blender 3D Modeling, Rigging, Animation & VFX",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: false,
        opt_in_mcp_ids: &["cad-blender-cli", "core-fs"],
        model_role_slots: &["vision", "script-coder", "fast-router"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-gamedev-ue5",
        title: "Game Dev (UE5 Blueprints, Unity 6, Godot 4)",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: true,
        opt_in_mcp_ids: &[
            "gamedev-unreal-ue5",
            "gamedev-unity-godot",
            "cad-blender-cli",
            "code-intel-pack",
        ],
        model_role_slots: &["agentic-coder", "spatial-planner", "asset-reviewer"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-audio-music",
        title: "Music Production, DAW Automation & Voice/Audio",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: false,
        opt_in_mcp_ids: &["core-fs", "docs-convert-md"],
        model_role_slots: &["audio-multimodal", "fast-assistant"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-video-design",
        title: "Video Editing, UI/UX & 2D Vector Design",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: false,
        opt_in_mcp_ids: &[
            "design-figma-context",
            "diagrams-excalidraw",
            "docs-convert-md",
        ],
        model_role_slots: &["vision-multimodal", "design-coder"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
    DomainPack {
        id: "pack-data-research",
        title: "Data Analysis, SQL/DuckDB & Open Research",
        default_enabled: false,
        silent_download_allowed: false,
        requires_draft_banner: false,
        opt_in_mcp_ids: &[
            "data-sql-readonly",
            "data-jupyter-sandbox",
            "search-arxiv-searxng",
            "memory-vector-qdrant",
        ],
        model_role_slots: &["reasoning", "embeddings", "citation-judge"],
        supported_hardware: ALL_HARDWARE_PROFILES,
    },
];

/// Returns all compiled-in declarative domain starter packs.
#[must_use]
pub fn default_domain_packs() -> &'static [DomainPack] {
    PACKS
}

/// Looks up one domain starter pack by exact ID.
#[must_use]
pub fn find_domain_pack(id: &str) -> Option<&'static DomainPack> {
    PACKS.iter().find(|p| p.id == id)
}

/// Conservative VRAM/RAM fit gate checking whether `required_mb` fits inside
/// `available_mb` after reserving `headroom_pct` (`0..=50`).
#[must_use]
pub fn fits_memory_budget(required_mb: u64, available_mb: u64, headroom_pct: u64) -> bool {
    if required_mb == 0 || available_mb == 0 || headroom_pct > 50 {
        return false;
    }
    let usable = available_mb.saturating_mul(100 - headroom_pct) / 100;
    required_mb <= usable
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_mcp_registry::default_native_mcp_catalog;
    use std::collections::BTreeSet;

    #[test]
    fn every_pack_references_real_catalog_mcp_ids_and_defaults_off() {
        let catalog_ids: BTreeSet<&str> =
            default_native_mcp_catalog().iter().map(|e| e.id).collect();
        let packs = default_domain_packs();
        assert_eq!(packs.len(), 8);
        let mut seen = BTreeSet::new();
        for p in packs {
            assert!(seen.insert(p.id), "duplicate pack {}", p.id);
            // SECURITY: deny-by-default and no silent multi-GB downloads (CCR-2).
            assert!(!p.default_enabled, "{} must default off", p.id);
            assert!(
                !p.silent_download_allowed,
                "{} must forbid silent downloads",
                p.id
            );
            assert_eq!(p.supported_hardware.len(), 5);
            for mcp_id in p.opt_in_mcp_ids {
                assert!(
                    catalog_ids.contains(mcp_id),
                    "pack {} references missing MCP id {}",
                    p.id,
                    mcp_id
                );
            }
        }
        assert!(
            find_domain_pack("pack-cad-3dprint")
                .unwrap()
                .requires_draft_banner
        );
        assert!(
            find_domain_pack("pack-gamedev-ue5")
                .unwrap()
                .requires_draft_banner
        );
    }

    #[test]
    fn memory_fit_gate_enforces_headroom() {
        assert!(fits_memory_budget(14_000, 20_000, 15));
        assert!(!fits_memory_budget(17_500, 20_000, 15));
        assert!(!fits_memory_budget(0, 20_000, 10));
        assert!(!fits_memory_budget(1_000, 20_000, 51));
    }
}
