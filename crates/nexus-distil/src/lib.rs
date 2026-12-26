// =============================================================================
// File: crates/nexus-distil/src/lib.rs
// Purpose: crate root of autonomous distillation (plan docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md).
//          Feature page: docs/features/autonomous-distillation.md; formats: docs/files/distil-record-formats.md.
//          `select` decides who may teach whom, `licence` whether the terms allow it, `priority` which pair goes
//          first and which pilot won, `auto` puts these together into one ordered list and writes the next plan, `overlap` whether training prompts leak benchmark items, `record` / `ledger`
//          keep the signed history, `service` describes a LoRA training job for another machine, `handover` seals that
//          job's training data for one provider key (LTS-2; docs/features/lora-data-handover.md), `claim` holds what
//          follows a job: claim, result, verdict and the choice of a provider (LTS-3, LTS-4).
// Inputs / trust boundaries: benchmark results and distillation records come from peers (UNTRUSTED until signature
//          and shape checks pass); the benchmark registry and licence table are compiled in.
// Security controls: CWE-347 / NIST SI-7 (signed canonical records), CWE-345 (choices recomputed from evidence, no
//          peer's word is taken), CWE-20 / CWE-400 (caps on sizes and counts), CWE-636 (fail closed on licences).
// Dependencies: see Cargo.toml (workspace pins only).
// =============================================================================

//! Who should teach whom, whether they may, and a signed record of it.

pub mod answers;
pub mod auto;
pub mod claim;
pub mod handover;
pub mod keys;
pub mod ledger;
pub mod licence;
pub mod offers;
pub mod overlap;
pub mod priority;
pub mod record;
pub mod scores;
pub mod select;
pub mod service;
