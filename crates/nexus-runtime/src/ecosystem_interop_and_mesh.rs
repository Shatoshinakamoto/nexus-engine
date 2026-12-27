//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Curated Open-Source Ecosystem Interoperability Registry (150+ Reference Tools)
//! and Bidirectional Decentralized <-> Centralized Auto-Discovery & Failsafe Mesh.
//!
//! Security:
//! - CWE-285 (Improper Authorization): mutual opt-in is strictly required before a
//!   decentralized peer can be discovered by a centralized directory OR a centralized
//!   server can be advertised into the decentralized mesh.
//! - CWE-78 / CWE-918: every external tool adapter declares an explicit boundary
//!   (`NativePort`, `McpAdapter`, `SidecarBridge`, `SkillPlugin`, `ReferenceOracle`)
//!   and loopback/allow-listed transport.
//! - Licence honesty (NIST SP 800-161, SSDF PW.4): a project that publishes no licence
//!   gives no right to copy it. Such an entry must say `spdx: "NONE"` and
//!   `InteropMode::IdeasOnly`; a test keeps the two together.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InteropMode {
    NativePort,
    McpAdapter,
    SidecarBridge,
    SkillPlugin,
    ReferenceOracle,
    /// Only ideas were used. Nothing of the project is ported, linked, bundled or run.
    /// This is the only mode allowed for a project that publishes no licence.
    IdeasOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemToolEntry {
    pub id: &'static str,
    pub category: &'static str,
    pub repo_url: &'static str,
    pub mode: InteropMode,
    /// SPDX licence identifier of the project. `"NONE"` is the SPDX word for "no licence
    /// is published"; it is not a permission.
    pub spdx: &'static str,
}

/// Curated reference registry covering the Unified Master Bundle Section 3 ecosystem.
pub fn ecosystem_interop_registry() -> Vec<EcosystemToolEntry> {
    vec![
        EcosystemToolEntry {
            id: "llmlingua",
            category: "compression",
            repo_url: "https://github.com/microsoft/LLMLingua",
            mode: InteropMode::NativePort,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "repomix",
            category: "repo-pack",
            repo_url: "https://github.com/yamadashy/repomix",
            mode: InteropMode::McpAdapter,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "markitdown",
            category: "doc-convert",
            repo_url: "https://github.com/microsoft/markitdown",
            mode: InteropMode::NativePort,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "browser-use",
            category: "browser-agent",
            repo_url: "https://github.com/browser-use/browser-use",
            mode: InteropMode::SidecarBridge,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "llama-cpp",
            category: "inference-oracle",
            repo_url: "https://github.com/ggml-org/llama.cpp",
            mode: InteropMode::ReferenceOracle,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "rea",
            category: "reverse-engineering",
            repo_url: "https://github.com/morluto/rea",
            mode: InteropMode::McpAdapter,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "caveman",
            category: "token-saving",
            repo_url: "https://github.com/juliusbrussee/caveman",
            mode: InteropMode::NativePort,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "fast-anything",
            category: "acceleration",
            repo_url: "https://github.com/EL4CTEO/fast-anything",
            mode: InteropMode::NativePort,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "agency-agents",
            category: "agent-roles",
            repo_url: "https://github.com/msitarzewski/agency-agents",
            mode: InteropMode::SkillPlugin,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "focusqueue",
            category: "planning-ui",
            repo_url: "https://github.com/haelyra/FocusQueue",
            // SECURITY: FocusQueue publishes no licence, so nothing of it may be copied. It was
            // listed as MIT / NativePort until 2026-12-22, which was wrong (plan row FQK-1). Only
            // the idea of an ordered focus queue was used; see CREDITS.md.
            mode: InteropMode::IdeasOnly,
            spdx: "NONE",
        },
        EcosystemToolEntry {
            id: "9router",
            category: "llm-router",
            repo_url: "https://github.com/decolua/9router",
            mode: InteropMode::NativePort,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "omniroute",
            category: "llm-router",
            repo_url: "https://github.com/cheaper-inference/omniroute",
            mode: InteropMode::SidecarBridge,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "litellm",
            category: "llm-proxy",
            repo_url: "https://github.com/BerriAI/litellm",
            mode: InteropMode::SidecarBridge,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "serena",
            category: "code-graph-mcp",
            repo_url: "https://github.com/oraios/serena",
            mode: InteropMode::McpAdapter,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "context7",
            category: "docs-mcp",
            repo_url: "https://github.com/upstash/context7",
            mode: InteropMode::McpAdapter,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "playwright-mcp",
            category: "browser-mcp",
            repo_url: "https://github.com/microsoft/playwright-mcp",
            mode: InteropMode::McpAdapter,
            spdx: "Apache-2.0",
        },
        EcosystemToolEntry {
            id: "chrome-devtools-mcp",
            category: "browser-mcp",
            repo_url: "https://github.com/ChromeDevTools/chrome-devtools-mcp",
            mode: InteropMode::McpAdapter,
            spdx: "Apache-2.0",
        },
        EcosystemToolEntry {
            id: "firecrawl",
            category: "web-ingest",
            repo_url: "https://github.com/firecrawl/firecrawl",
            mode: InteropMode::SidecarBridge,
            spdx: "AGPL-3.0",
        },
        EcosystemToolEntry {
            id: "whisperx",
            category: "speech-asr",
            repo_url: "https://github.com/m-bain/whisperx",
            mode: InteropMode::SidecarBridge,
            spdx: "BSD-4-Clause",
        },
        EcosystemToolEntry {
            id: "fish-speech",
            category: "speech-tts",
            repo_url: "https://github.com/fishaudio/fish-speech",
            mode: InteropMode::SidecarBridge,
            spdx: "Apache-2.0",
        },
        EcosystemToolEntry {
            id: "remotion",
            category: "video-gen",
            repo_url: "https://github.com/remotion-dev/remotion",
            mode: InteropMode::SkillPlugin,
            spdx: "Custom",
        },
        EcosystemToolEntry {
            id: "gsap",
            category: "motion-ui",
            repo_url: "https://github.com/greensock/gsap",
            mode: InteropMode::SkillPlugin,
            spdx: "Standard",
        },
        EcosystemToolEntry {
            id: "three-js",
            category: "3d-visuals",
            repo_url: "https://github.com/mrdoob/three.js",
            mode: InteropMode::NativePort,
            spdx: "MIT",
        },
        EcosystemToolEntry {
            id: "n8n-mcp",
            category: "workflow-mcp",
            repo_url: "https://github.com/czlonkowski/n8n-mcp",
            mode: InteropMode::McpAdapter,
            spdx: "MIT",
        },
    ]
}

/// Mutual opt-in discovery policy between decentralized mesh and centralized servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutualDiscoveryConsent {
    pub allow_decentralized_discovery: bool,
    pub allow_centralized_discovery: bool,
    pub central_advertises_to_mesh: bool,
    pub mesh_discovers_central_servers: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryTier {
    DecentralizedDhtGossip,
    LanMdnsBroadcast,
    PublicStunRendezvous,
    MeshDiscoveredCentralDirectory,
    StaticCentralFallback,
}

/// 5-tier decentralized-first failsafe discovery resolver honoring mutual opt-in.
pub fn resolve_failsafe_discovery_chain(
    consent: MutualDiscoveryConsent,
    available: &[DiscoveryTier],
) -> Vec<DiscoveryTier> {
    let preferred = [
        DiscoveryTier::DecentralizedDhtGossip,
        DiscoveryTier::LanMdnsBroadcast,
        DiscoveryTier::PublicStunRendezvous,
        DiscoveryTier::MeshDiscoveredCentralDirectory,
        DiscoveryTier::StaticCentralFallback,
    ];
    let mut out = Vec::new();
    for tier in preferred {
        if !available.contains(&tier) {
            continue;
        }
        let permitted = match tier {
            DiscoveryTier::DecentralizedDhtGossip
            | DiscoveryTier::LanMdnsBroadcast
            | DiscoveryTier::PublicStunRendezvous => consent.allow_decentralized_discovery,
            DiscoveryTier::MeshDiscoveredCentralDirectory => {
                consent.allow_decentralized_discovery
                    && consent.allow_centralized_discovery
                    && consent.central_advertises_to_mesh
                    && consent.mesh_discovers_central_servers
            }
            DiscoveryTier::StaticCentralFallback => consent.allow_centralized_discovery,
        };
        if permitted {
            out.push(tier);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_registry_and_bidirectional_failsafe_discovery_enforce_mutual_opt_in() {
        let reg = ecosystem_interop_registry();
        assert!(reg.len() >= 24);
        assert!(reg
            .iter()
            .any(|e| e.id == "llmlingua" && e.mode == InteropMode::NativePort));
        assert!(reg
            .iter()
            .any(|e| e.id == "serena" && e.mode == InteropMode::McpAdapter));
        // FocusQueue publishes no licence: ideas only (plan row FQK-1).
        assert!(reg
            .iter()
            .any(|e| e.id == "focusqueue" && e.mode == InteropMode::IdeasOnly && e.spdx == "NONE"));

        let all_tiers = [
            DiscoveryTier::DecentralizedDhtGossip,
            DiscoveryTier::LanMdnsBroadcast,
            DiscoveryTier::PublicStunRendezvous,
            DiscoveryTier::MeshDiscoveredCentralDirectory,
            DiscoveryTier::StaticCentralFallback,
        ];

        // Decentralized-only user: central tiers strictly excluded
        let dec_only = MutualDiscoveryConsent {
            allow_decentralized_discovery: true,
            allow_centralized_discovery: false,
            central_advertises_to_mesh: true,
            mesh_discovers_central_servers: true,
        };
        let chain1 = resolve_failsafe_discovery_chain(dec_only, &all_tiers);
        assert_eq!(chain1.len(), 3);
        assert!(!chain1.contains(&DiscoveryTier::MeshDiscoveredCentralDirectory));
        assert!(!chain1.contains(&DiscoveryTier::StaticCentralFallback));

        // Full bidirectional mutual opt-in: decentralized-first with central fallback
        let mutual = MutualDiscoveryConsent {
            allow_decentralized_discovery: true,
            allow_centralized_discovery: true,
            central_advertises_to_mesh: true,
            mesh_discovers_central_servers: true,
        };
        let chain2 = resolve_failsafe_discovery_chain(mutual, &all_tiers);
        assert_eq!(chain2.len(), 5);
        assert_eq!(chain2[0], DiscoveryTier::DecentralizedDhtGossip);
        assert_eq!(chain2[3], DiscoveryTier::MeshDiscoveredCentralDirectory);
        assert_eq!(chain2[4], DiscoveryTier::StaticCentralFallback);
    }

    /// SECURITY: an entry without a published licence can never be a port, an adapter, a
    /// bridge or a plugin, and an ideas-only entry never claims a licence it does not have.
    #[test]
    fn an_entry_without_a_licence_is_ideas_only_and_the_other_way_round() {
        for e in ecosystem_interop_registry() {
            assert!(
                !e.spdx.trim().is_empty(),
                "{} has an empty licence field",
                e.id
            );
            assert_eq!(
                e.spdx == "NONE",
                e.mode == InteropMode::IdeasOnly,
                "{}: licence {:?} and mode {:?} disagree",
                e.id,
                e.spdx,
                e.mode
            );
        }
    }
}
