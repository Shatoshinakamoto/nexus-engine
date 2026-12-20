// =============================================================================
// File: crates/nexus-mesh/src/reexec.rs
// Purpose: Proof of verifier execution for untrusted public-mesh peers (encyclopedia CAP-225),
//          re-execution branch: a submitted `.nxdataset` row must come with a content-addressed
//          deterministic test artifact (`artifact://<sha256>`) and a signed receipt of its
//          outcome; any receiving peer re-runs the artifact itself in under 100 ms and accepts
//          the row only if its own outcome hash equals the receipt's. Artifacts are data, not
//          code: linear-time regex cases and literal must/must-not checks over the row.
//          The hardware-enclave attestation branch and zero-knowledge proofs are NOT built;
//          receipts that only carry an attestation are refused (`attestation_not_supported`).
// Inputs:  artifacts and receipts from peers (untrusted).
// Outputs: verdicts; signed receipts.
// Security controls: no code execution of peer content (CWE-94): only the `regex` crate's
//          linear-time engine with a size limit (CWE-1333) and literal matching; artifact id =
//          SHA-256 of its bytes (CWE-345); 100 ms budget and case caps (CWE-400); receipts are
//          Ed25519-signed (Purpose::VerifierReceipt).
// Dependencies: regex (workspace pin), crate identity.rs.
// =============================================================================

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, Purpose};
use crate::scrubber::GeneralizedRecord;
use crate::{MeshError, Result};

/// Re-execution budget.
pub const BUDGET: Duration = Duration::from_millis(100);
const MAX_ARTIFACT: usize = 64 * 1024;
const MAX_CASES: usize = 256;

/// A deterministic test artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Artifact {
    /// The row's solution is a regex (e.g. an input validator); cases say which inputs it must
    /// accept or reject.
    RegexCases { cases: Vec<(String, bool)> },
    /// Literal checks over the row's solution text.
    TextChecks {
        must_contain: Vec<String>,
        must_not_contain: Vec<String>,
    },
}

/// Content address of an artifact.
pub fn artifact_id(bytes: &[u8]) -> String {
    format!("artifact://{}", hex::encode(crate::sha256(&[bytes])))
}

/// Runs an artifact against a row. Returns (passed, outcome hash).
/// Errors: `artifact_too_large`, `artifact_parse`, `artifact_regex`, `artifact_budget`.
pub fn run(artifact: &[u8], row: &GeneralizedRecord) -> Result<(bool, String)> {
    if artifact.len() > MAX_ARTIFACT {
        return Err(MeshError("artifact_too_large"));
    }
    let a: Artifact = serde_json::from_slice(artifact).map_err(|_| MeshError("artifact_parse"))?;
    let t0 = Instant::now();
    let results: Vec<bool> = match &a {
        Artifact::RegexCases { cases } => {
            if cases.len() > MAX_CASES {
                return Err(MeshError("artifact_too_large"));
            }
            // SECURITY: linear-time engine with a compiled-size cap (no catastrophic backtracking).
            let re = regex::RegexBuilder::new(&row.solution_pattern)
                .size_limit(1 << 20)
                .build()
                .map_err(|_| MeshError("artifact_regex"))?;
            cases
                .iter()
                .map(|(input, want)| re.is_match(input) == *want)
                .collect()
        }
        Artifact::TextChecks {
            must_contain,
            must_not_contain,
        } => {
            if must_contain.len() + must_not_contain.len() > MAX_CASES {
                return Err(MeshError("artifact_too_large"));
            }
            must_contain
                .iter()
                .map(|s| row.solution_pattern.contains(s.as_str()))
                .chain(
                    must_not_contain
                        .iter()
                        .map(|s| !row.solution_pattern.contains(s.as_str())),
                )
                .collect()
        }
    };
    if t0.elapsed() > BUDGET {
        return Err(MeshError("artifact_budget"));
    }
    let passed = results.iter().all(|x| *x);
    let bits: Vec<u8> = results.iter().map(|b| *b as u8).collect();
    let outcome = hex::encode(crate::sha256(&[
        artifact_id(artifact).as_bytes(),
        row.solution_pattern.as_bytes(),
        &bits,
    ]));
    Ok((passed, outcome))
}

/// A signed claim that a row passed an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// `artifact://<sha256>`.
    pub artifact: String,
    /// Outcome hash.
    pub outcome: String,
    /// Passed flag.
    pub passed: bool,
    /// Hardware attestation (not supported; must be empty).
    #[serde(default)]
    pub attestation: String,
    /// Submitter key (hex).
    pub submitter: String,
    /// Signature (hex).
    pub sig: String,
}

fn body(r: &Receipt) -> Vec<u8> {
    format!("{}|{}|{}|{}", r.artifact, r.outcome, r.passed, r.submitter).into_bytes()
}

/// Runs and signs (submitter side).
pub fn attest(id: &MeshIdentity, artifact: &[u8], row: &GeneralizedRecord) -> Result<Receipt> {
    let (passed, outcome) = run(artifact, row)?;
    let mut r = Receipt {
        artifact: artifact_id(artifact),
        outcome,
        passed,
        attestation: String::new(),
        submitter: id.public_hex(),
        sig: String::new(),
    };
    r.sig = hex::encode(id.sign(Purpose::VerifierReceipt, &body(&r)));
    Ok(r)
}

/// Re-executes and checks a receipt (receiving peer side). Ok(()) only when the artifact
/// matches its address, the signature is valid, the re-run outcome equals the receipt and the
/// row passed. Errors: `attestation_not_supported`, `receipt_sig`, `artifact_mismatch`,
/// `outcome_mismatch`, `row_failed`, run errors.
pub fn check(r: &Receipt, artifact: &[u8], row: &GeneralizedRecord) -> Result<()> {
    if !r.attestation.is_empty() {
        return Err(MeshError("attestation_not_supported"));
    }
    let pk: [u8; 32] = crate::parse_hex(&r.submitter).map_err(|_| MeshError("receipt_sig"))?;
    let sig = hex::decode(&r.sig).map_err(|_| MeshError("receipt_sig"))?;
    if !verify(&pk, Purpose::VerifierReceipt, &body(r), &sig) {
        return Err(MeshError("receipt_sig"));
    }
    if artifact_id(artifact) != r.artifact {
        return Err(MeshError("artifact_mismatch"));
    }
    let (passed, outcome) = run(artifact, row)?;
    if outcome != r.outcome {
        return Err(MeshError("outcome_mismatch"));
    }
    if !passed || !r.passed {
        return Err(MeshError("row_failed"));
    }
    Ok(())
}
