// =============================================================================
// File: crates/nexus-p2pg/src/lib.rs
// Purpose: The P2P-AI split-model stage protocol, byte-compatible with the C++ runtime of the P2P-AI repository
//          (P2P-AI-Distributed/CPP, `p2p_stage_worker` / `p2p_stage_head`), so a NEXUS stage can stand in for a
//          C++ stage on either side of a two-stage session (ADR-038 phase E4, "Nexus stage worker").
//          This crate is protocol only: frames, plans, sealed messages, the plan ledger, key and trust files and
//          SPIFFE peer ids. Sockets, TLS and the model live in nexus-runtime (`p2pg_tls`, `p2pg_stage`).
// Inputs / trust boundaries: every byte from a peer (frames, plans, activations, certificates) is untrusted until
//          the functions here have checked it; key and trust files are operator input with permission checks.
// Outputs: decoded and verified protocol values, or an [`error::P2pgError`] with a fixed, stable code.
// Security controls (each module repeats the details):
//   - CWE-20 / CWE-125 / CWE-130 / CWE-770: every length is checked against a cap before allocation or indexing.
//   - CWE-345 / CWE-347: plans and stage messages are Ed25519-signed over domain-separated canonical bytes; only
//     canonical plan encodings are accepted, so the signed bytes are exactly the parsed fields.
//   - CWE-294: strict sequence numbers, a bounded replay cache and a persistent, owner-only plan ledger.
//   - CWE-287 / CWE-290: SPIFFE peer ids parsed strictly, so the TLS identity can be bound to the plan.
//   - CWE-209 / CWE-117: error codes carry no peer text; peer strings are sanitized before logging.
//   - CWE-327: Ed25519 / SHA-256 / CSPRNG from `ring` only.
// Dependencies: ring (workspace pin), crc32fast, base64 (both already in Cargo.lock); windows-sys on Windows only.
//          Unsafe code is denied everywhere except the Windows-only `winacl` module (Win32 ACL calls).
// Wire reference: P2P-AI-Distributed/CPP/protocol/protocol-v0.1.md, protocol-v0.2.md section 7, and
//          runtime/src/stage_protocol.cpp (the reference implementation this crate mirrors).
// =============================================================================

//! P2P-AI stage protocol (`P2PG` v0.1 frames, `P2PGPU-PLAN-V1` plans, `P2PGPU-STAGE-V1` sealed messages).

// SECURITY: deny (not forbid) so that only `winacl` can opt in with a module-level allow; every other module stays
// free of unsafe code.
#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod error;
pub mod files;
pub mod frame;
pub mod keys;
pub mod latent;
pub mod ledger;
pub mod plan;
pub mod seal;
pub mod serve;
pub mod spiffe;
#[cfg(windows)]
mod winacl;
mod wire;

pub use error::{ErrorCode, P2pgError, Result};
