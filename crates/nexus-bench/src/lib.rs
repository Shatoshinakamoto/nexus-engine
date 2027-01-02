// =============================================================================
// File: crates/nexus-bench/src/lib.rs
// Purpose: crate root of network benchmark scoring (plan docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md, rows NBS-1,
//          NBS-3, NBS-20). Feature page: docs/features/network-benchmark-scoring.md; formats:
//          docs/files/bench-record-formats.md.
// Inputs / trust boundaries: result and import records come from network providers and importers (UNTRUSTED until
//          their signature and shape checks pass); the registry and weight profiles are compiled in.
// Security controls: signed canonical records (CWE-347, NIST SI-7), strict limits on sizes and values (CWE-20,
//          CWE-400), no floats in signed text (one value = one signed text), deterministic scoring so anyone can
//          recompute a published score (NIST AU-10 non-repudiation of inputs).
// Dependencies: see Cargo.toml (workspace pins only).
// =============================================================================

//! NEXUS network benchmark scoring: registry, signed records and the Universal Score.

pub mod aliases;
pub mod api;
pub mod cli;
pub mod connectome_jepa;
pub mod csv;
pub mod decentral;
pub mod evidence;
pub mod export;
pub mod hardware;
pub mod hfexport;
pub mod host;
pub mod hyperbolic_3d;
pub mod hyperbolic_recall;
pub mod importers;
pub mod irt;
pub mod judge;
pub mod markdown;
pub mod meta_metrics;
pub mod normalize;
pub mod pack;
pub mod parts;
pub mod profile;
pub mod quality;
pub mod record;
pub mod registry;
pub mod review;
pub mod review_trust;
pub mod router_comparison;
pub mod rubric_distill_gate;
pub mod score;
pub mod sheet;
pub mod swarm;
pub mod tally;
pub mod vendor;
