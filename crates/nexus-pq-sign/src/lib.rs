// =============================================================================
// File: crates/nexus-pq-sign/src/lib.rs
// Purpose: crate root of `nexus-pq-sign` (NTI-106): hybrid Ed25519 + ML-DSA-65 signatures for every long-lived
//          signed NEXUS artifact, so files signed today stay trustworthy after large quantum computers exist
//          ("harvest now, forge later" against signatures that must stay valid for years).
// Modules:
//   - `mldsa`: ML-DSA-65 signing keys (owner-only PKCS#8 files) and verification (NTI-91 code, moved unchanged).
//   - `hybrid`: the shared v2 envelope: both signatures over one domain-separated message that names both keys.
//   - `key_file` (+ `winacl` on Windows): owner-only creation and checks for private key files (NTI-PC-91).
// Trust boundaries: envelopes and signatures come from files and peers (untrusted); key files are local (checked
//          to be owner-only before use). No network access, no global state except reading `NEXUS_REQUIRE_PQ`.
// Security controls: NIST FIPS 204, RFC 8032, SP 800-131A, CNSA 2.0 hybrid transition; CWE-327, CWE-347, CWE-732,
//          CWE-20, CWE-400, CWE-209. See docs/features/hybrid-signatures.md.
// Dependencies: aws-lc-rs =1.20.0 (ML-DSA-65), ring =0.17.14 (Ed25519), sha2, hex, serde; libc / windows-sys for the
//          key file owner checks. All already pinned in the workspace.
// =============================================================================

//! Hybrid post-quantum signatures for NEXUS artifacts.

pub mod hybrid;
pub mod key_file;
pub mod mldsa;
#[cfg(windows)]
pub mod winacl;

pub use hybrid::{Checked, Policy, Presented, Refusal, Signatures};
pub use mldsa::PqSigningKey;
