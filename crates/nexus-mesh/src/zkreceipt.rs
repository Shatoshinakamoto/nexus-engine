//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// Security references in this file: NIST SC-13, CWE-345, CWE-20, CWE-400 (cited in the comments below).
//
// File: crates/nexus-mesh/src/zkreceipt.rs
// Purpose: Zero-knowledge branch of the proof of verifier execution for untrusted public-mesh
//          peers (encyclopedia CAP-225). `reexec.rs` is the re-execution branch (any peer re-runs
//          a deterministic artifact in < 100 ms). This module lets a peer accept a row's
//          "passed the verifier" claim WITHOUT re-running it and without holding the row text:
//          the submitter attaches a Groth16 proof (crate nexus-zk-audit, BLS12-381) that the
//          artifact's literal must-not checks were evaluated over the exact bytes whose SHA-256
//          is the row digest, and that none of the forbidden strings occurs. A receiving peer
//          checks the proof against the digest it already holds (e.g. from Merkle-CRDT gossip),
//          which takes milliseconds, before it downloads or admits the row.
//
//          Flow:
//            1. Verifier peer: `ZkVerifier::new(artifact)` runs the Groth16 setup for that
//               artifact and the fixed row length ZK_ROW_BYTES (it keeps the setup, so the
//               submitter cannot hold the trapdoor) and hands the proving parameters out.
//            2. Submitter: `attest(identity, &setup, artifact, row)` pads the row, proves,
//               signs the receipt (Ed25519, Purpose::VerifierReceipt, body prefixed "zk|").
//            3. Any peer holding the verifier's setup: `ZkVerifier::check(receipt, row_digest)`.
//
// What is proven, exactly: "the padded row bytes with this SHA-256 contain none of the
//          artifact's must_not_contain strings". Not proven: must_contain checks and regex cases
//          (the circuit is a substring OR; artifacts with those are refused with
//          `zk_artifact_unsupported` and stay on the re-execution branch). The hardware-enclave
//          attestation alternative of CAP-225 is not built.
// Inputs:  artifacts, rows (submitter side, trusted local data); receipts from peers (untrusted).
// Outputs: ZkReceipt (JSON-serialisable), verdicts.
// Security controls:
//   - Vetted proof system only (zkcrypto bellman/groth16/bls12_381 through nexus-zk-audit, exact
//     pins), no home-made cryptography (CLAUDE.md section 3, NIST SC-13).
//   - Soundness: proofs are verified only against the VERIFIER's own setup; parameters coming
//     from the submitter are never used (nexus-zk-audit `verify` refuses a foreign vk digest).
//   - CWE-345: the receipt binds artifact id, row digest and the disclosure, and is signed with
//     the submitter's Ed25519 mesh key under a "zk|" body prefix, so a re-execution receipt can
//     never be replayed as a ZK receipt or the reverse.
//   - CWE-20 / CWE-400: row length capped at ZK_ROW_BYTES, NUL bytes refused (NUL is the pad),
//     at most 16 patterns of 1..=32 bytes (nexus-zk-audit limits), hex fields length-checked.
//   - Fail closed: any mismatch, a "fail" verdict, or an unparsable field is a refusal.
// Dependencies: nexus-zk-audit (workspace crate, optional, feature `zk`), crate identity.rs.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, Purpose};
use crate::reexec::{artifact_id, Artifact};
use crate::scrubber::GeneralizedRecord;
use crate::{MeshError, Result};
use nexus_zk_audit::{CweRule, Disclosure, Setup};

/// Fixed length every row is padded to before proving (one Groth16 setup per artifact covers
/// every row up to this size). 256 bytes = 5 SHA-256 blocks.
pub const ZK_ROW_BYTES: usize = 256;

/// A zero-knowledge verifier receipt (the submitter's claim, checked by peers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkReceipt {
    /// `artifact://<sha256>` of the verifier artifact.
    pub artifact: String,
    /// SHA-256 (hex) of the padded row (the digest peers already hold).
    pub row_sha256: String,
    /// The Groth16 disclosure package (verdict, digest, proof, vk digest).
    pub disclosure: Disclosure,
    /// Submitter mesh key (hex).
    pub submitter: String,
    /// Ed25519 signature (hex) over the body.
    pub sig: String,
}

fn body(r: &ZkReceipt) -> Vec<u8> {
    // SECURITY: "zk|" prefix separates this body from reexec receipt bodies (CWE-345).
    format!(
        "zk|{}|{}|{}|{}|{}",
        r.artifact, r.row_sha256, r.disclosure.proof_hex, r.disclosure.vk_sha256, r.submitter
    )
    .into_bytes()
}

/// The row bytes that are proven: the solution text, NUL-padded to ZK_ROW_BYTES.
///
/// Errors: `zk_row_too_long` (over ZK_ROW_BYTES), `zk_row_nul` (the text contains NUL, the pad).
pub fn padded_row(row: &GeneralizedRecord) -> Result<Vec<u8>> {
    let t = row.solution_pattern.as_bytes();
    if t.len() > ZK_ROW_BYTES {
        return Err(MeshError("zk_row_too_long"));
    }
    if t.contains(&0) {
        return Err(MeshError("zk_row_nul"));
    }
    let mut v = t.to_vec();
    v.resize(ZK_ROW_BYTES, 0);
    Ok(v)
}

/// Plain FIPS 180-4 SHA-256 (hex) of the padded row (no length prefix: it must equal the digest
/// the circuit computes): the digest a peer needs to check a ZK receipt.
pub fn row_digest(row: &GeneralizedRecord) -> Result<String> {
    use sha2::{Digest, Sha256};
    Ok(hex::encode(Sha256::digest(padded_row(row)?)))
}

/// The circuit rule for an artifact: only `TextChecks` with must-not strings and no must-contain
/// strings can be proven. The title carries the artifact id, so the rule digest (and therefore the
/// setup and every proof) is bound to that exact artifact.
///
/// Errors: `artifact_parse`, `zk_artifact_unsupported`, `zk_rule`.
pub fn rule_for(artifact: &[u8]) -> Result<CweRule> {
    let a: Artifact = serde_json::from_slice(artifact).map_err(|_| MeshError("artifact_parse"))?;
    let pats = match a {
        Artifact::TextChecks {
            must_contain,
            must_not_contain,
        } if must_contain.is_empty() && !must_not_contain.is_empty() => must_not_contain,
        _ => return Err(MeshError("zk_artifact_unsupported")),
    };
    // SECURITY: a pattern containing NUL could match the padding; refuse it (CWE-20).
    if pats.iter().any(|p| p.as_bytes().contains(&0)) {
        return Err(MeshError("zk_rule"));
    }
    let rule = CweRule {
        cwe: "CWE-20".into(),
        title: format!("nexus-mesh verifier {}", artifact_id(artifact)),
        patterns: pats,
    };
    rule.validate().map_err(|_| MeshError("zk_rule"))?;
    Ok(rule)
}

/// The verifier peer's side: owns the Groth16 setup for one artifact.
pub struct ZkVerifier {
    artifact: String,
    setup: Setup,
}

impl ZkVerifier {
    /// Runs the Groth16 setup for `artifact` (seconds in release builds; do it once per artifact).
    ///
    /// Errors: as [`rule_for`], plus `zk_setup`.
    pub fn new(artifact: &[u8]) -> Result<Self> {
        let rule = rule_for(artifact)?;
        let setup =
            nexus_zk_audit::setup(&rule, ZK_ROW_BYTES).map_err(|_| MeshError("zk_setup"))?;
        Ok(Self {
            artifact: artifact_id(artifact),
            setup,
        })
    }

    /// The setup a submitter proves with (the verifying key inside stays this peer's reference).
    pub fn setup(&self) -> &Setup {
        &self.setup
    }

    /// SHA-256 of this verifier's verifying key (publish it next to the artifact).
    pub fn vk_sha256(&self) -> Result<String> {
        self.setup.vk_digest().map_err(|_| MeshError("zk_setup"))
    }

    /// Checks a ZK receipt against the row digest this peer already holds. Ok(()) only when the
    /// signature is valid, the artifact is this verifier's, the disclosure is for `row_sha256`,
    /// the proof verifies against THIS verifier's setup, and the proven verdict is "pass".
    ///
    /// Errors: `receipt_sig`, `artifact_mismatch`, `zk_digest_mismatch`, `zk_proof`, `row_failed`.
    pub fn check(&self, r: &ZkReceipt, row_sha256: &str) -> Result<()> {
        let pk: [u8; 32] = crate::parse_hex(&r.submitter).map_err(|_| MeshError("receipt_sig"))?;
        let sig = hex::decode(&r.sig).map_err(|_| MeshError("receipt_sig"))?;
        if !verify(&pk, Purpose::VerifierReceipt, &body(r), &sig) {
            return Err(MeshError("receipt_sig"));
        }
        if r.artifact != self.artifact {
            return Err(MeshError("artifact_mismatch"));
        }
        if r.row_sha256 != row_sha256 || r.disclosure.file_sha256 != row_sha256 {
            return Err(MeshError("zk_digest_mismatch"));
        }
        // SECURITY: verified against this peer's own setup; a foreign vk / rule / length is refused.
        let failed = nexus_zk_audit::verify(&self.setup, &r.disclosure)
            .map_err(|_| MeshError("zk_proof"))?;
        if failed {
            return Err(MeshError("row_failed"));
        }
        Ok(())
    }
}

/// Submitter side: proves the artifact's must-not checks on the padded row and signs the receipt.
/// The proof is made with the VERIFIER's setup (handed out by the verifier peer).
///
/// Errors: as [`padded_row`] / [`rule_for`], `artifact_mismatch` (setup made for another artifact),
/// `row_failed` (a forbidden string occurs: no receipt is issued), `zk_prove`.
pub fn attest(
    id: &MeshIdentity,
    setup: &Setup,
    artifact: &[u8],
    row: &GeneralizedRecord,
) -> Result<ZkReceipt> {
    let rule = rule_for(artifact)?;
    if rule != setup.rule {
        return Err(MeshError("artifact_mismatch"));
    }
    let padded = padded_row(row)?;
    if rule.violated_by(&padded) {
        return Err(MeshError("row_failed"));
    }
    let disclosure = nexus_zk_audit::prove(setup, &padded).map_err(|_| MeshError("zk_prove"))?;
    let mut r = ZkReceipt {
        artifact: artifact_id(artifact),
        row_sha256: disclosure.file_sha256.clone(),
        disclosure,
        submitter: id.public_hex(),
        sig: String::new(),
    };
    r.sig = hex::encode(id.sign(Purpose::VerifierReceipt, &body(&r)));
    Ok(r)
}
