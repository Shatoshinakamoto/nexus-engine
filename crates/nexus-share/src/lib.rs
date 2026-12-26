// =============================================================================
// File: crates/nexus-share/src/lib.rs
// Purpose: crate root of the community sharing hub core (plan docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md, rows
//          CSH-1..CSH-7). Feature page: docs/features/community-sharing-hub.md; format: docs/files/share-package-format.md.
// Inputs / trust boundaries: see each module; everything read from peers, gateways or IPFS is untrusted.
// Security controls: signed canonical manifests (CWE-347), every block re-hashed (CWE-345), redaction before
//          publish (CWE-532), strict size/shape limits (CWE-400), no code-bearing formats (CWE-502).
// Dependencies: see Cargo.toml (all workspace pins, no new third-party crate).
// =============================================================================

//! NEXUS community sharing hub: `nexus-share-v1` packages, IPFS-compatible content ids, kinds, LoRA fit grades.

pub mod blocks;
pub mod canonical;
pub mod car;
pub mod cid;
pub mod collection;
pub mod dataset;
pub mod exchange;
pub mod fit;
pub mod hub;
pub mod index;
pub mod ipfs;
pub mod kinds;
pub mod lease;
pub mod licence;
pub mod lineage;
pub mod lora;
pub mod manifest;
pub mod packs;
pub mod preview;
pub mod proof;
pub mod publish;
pub mod recruit;
pub mod related;
pub mod snapshot;
pub mod tensors;
pub mod unixfs;
pub mod vote;
