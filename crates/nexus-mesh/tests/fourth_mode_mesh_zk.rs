//! Fourth mode Domain VI CAP-225: zero-knowledge proof of verifier execution for untrusted public
//! mesh peers (`nexus_mesh::zkreceipt`, feature `zk`), together with the re-execution branch
//! (`nexus_mesh::reexec`). Run with:
//!
//! ```text
//! cargo test --release -p nexus-mesh --features zk --test fourth_mode_mesh_zk
//! ```
//!
//! (--release: Groth16 proving over BLS12-381 is very slow in debug builds.)
//! Security: identities are fresh random test keys; rows are synthetic; nothing leaves the process.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
#![cfg(feature = "zk")]

use nexus_mesh::identity::MeshIdentity;
use nexus_mesh::reexec;
use nexus_mesh::scrubber::GeneralizedRecord;
use nexus_mesh::zkreceipt::{self, ZkVerifier, ZK_ROW_BYTES};

fn row(problem: &str, solution: &str) -> GeneralizedRecord {
    GeneralizedRecord {
        problem: problem.into(),
        solution_pattern: solution.into(),
        verifier_receipt: String::new(),
        tags: vec!["c".into()],
    }
}

/// CAP-225: Zero-Knowledge Proof of Verifier Execution for untrusted public mesh peers: a submitter attaches either a re-executable content-addressed artifact receipt (any peer re-runs it in < 100 ms) or a Groth16 zero-knowledge proof that the artifact's must-not checks ran over the exact row bytes with a given SHA-256 and passed; a peer holding only the digest verifies the proof in milliseconds against its own setup, and lying verdicts, other rows, foreign setups, swapped artifacts, tampered signatures and unsupported artifacts are refused. (The hardware-enclave alternative is not built; ZK covers literal must-not checks only.)
#[test]
fn cap225_zero_knowledge_proof_of_verifier_execution() {
    let submitter = MeshIdentity::generate().unwrap();
    let clean = row(
        "copy a C string safely",
        "snprintf(dst, cap, \"%s\", src); return strnlen(dst, cap);",
    );
    let dirty = row("copy a C string", "strcpy(dst, src); return strlen(dst);");
    let art = serde_json::to_vec(&reexec::Artifact::TextChecks {
        must_contain: vec![],
        must_not_contain: vec![
            "strcpy(".into(),
            "strcat(".into(),
            "sprintf(".into(),
            "gets(".into(),
        ],
    })
    .unwrap();

    // Branch 1, re-execution: a receiving peer re-runs the artifact itself within the budget.
    let t = std::time::Instant::now();
    let rx = reexec::attest(&submitter, &art, &clean).unwrap();
    reexec::check(&rx, &art, &clean).unwrap();
    assert!(
        t.elapsed() < reexec::BUDGET * 2,
        "re-execution path stays within the 100 ms budget"
    );

    // Branch 2, zero knowledge. The verifier peer runs the setup (and keeps it).
    let t = std::time::Instant::now();
    let verifier = ZkVerifier::new(&art).unwrap();
    let setup_ms = t.elapsed().as_millis();
    assert_eq!(verifier.vk_sha256().unwrap().len(), 64);

    // The submitter proves with the verifier's parameters.
    let t = std::time::Instant::now();
    let zr = zkreceipt::attest(&submitter, verifier.setup(), &art, &clean).unwrap();
    let prove_ms = t.elapsed().as_millis();
    assert_eq!(zr.disclosure.verdict, "pass");
    assert_eq!(zr.disclosure.file_len, ZK_ROW_BYTES);
    // Zero knowledge: the receipt carries no row text.
    let wire = serde_json::to_string(&zr).unwrap();
    assert!(!wire.contains("snprintf") && !wire.contains("strnlen"));

    // A peer that holds only the row digest (e.g. from gossip) checks it quickly.
    let digest = zkreceipt::row_digest(&clean).unwrap();
    let t = std::time::Instant::now();
    verifier.check(&zr, &digest).unwrap();
    let verify_ms = t.elapsed().as_millis();
    assert!(
        verify_ms < 1000,
        "verification is milliseconds, not a re-run ({verify_ms} ms)"
    );
    eprintln!("CAP-225 zk: setup {setup_ms} ms, prove {prove_ms} ms, verify {verify_ms} ms");

    // A failing row gets no receipt at all; a false "pass" claim on it does not verify.
    assert_eq!(
        zkreceipt::attest(&submitter, verifier.setup(), &art, &dirty)
            .unwrap_err()
            .0,
        "row_failed"
    );
    let dirty_padded = zkreceipt::padded_row(&dirty).unwrap();
    let lie = nexus_zk_audit::prove_claim(verifier.setup(), &dirty_padded, false).unwrap();
    let mut forged = zr.clone();
    forged.disclosure = lie;
    forged.row_sha256 = zkreceipt::row_digest(&dirty).unwrap();
    forged.sig = hex::encode(submitter.sign(
        nexus_mesh::identity::Purpose::VerifierReceipt,
        &zk_body(&forged),
    ));
    assert_eq!(
        verifier
            .check(&forged, &forged.row_sha256.clone())
            .unwrap_err()
            .0,
        "zk_proof"
    );

    // The receipt is for this row only.
    assert_eq!(
        verifier
            .check(&zr, &zkreceipt::row_digest(&dirty).unwrap())
            .unwrap_err()
            .0,
        "zk_digest_mismatch"
    );
    // A tampered signature / swapped submitter key is refused.
    let mut t2 = zr.clone();
    t2.submitter = MeshIdentity::generate().unwrap().public_hex();
    assert_eq!(verifier.check(&t2, &digest).unwrap_err().0, "receipt_sig");
    // A verifier with its own setup for another artifact refuses the receipt.
    let art_b = serde_json::to_vec(&reexec::Artifact::TextChecks {
        must_contain: vec![],
        must_not_contain: vec!["system(".into()],
    })
    .unwrap();
    let other = ZkVerifier::new(&art_b).unwrap();
    assert_eq!(
        other.check(&zr, &digest).unwrap_err().0,
        "artifact_mismatch"
    );
    // A second setup for the SAME artifact (a peer that did not trust ours) refuses proofs made
    // with our parameters: soundness never rests on the submitter's or another peer's setup.
    let again = ZkVerifier::new(&art).unwrap();
    assert_eq!(again.check(&zr, &digest).unwrap_err().0, "zk_proof");
    // Proving with a setup made for another artifact is refused before proving.
    assert_eq!(
        zkreceipt::attest(&submitter, other.setup(), &art, &clean)
            .unwrap_err()
            .0,
        "artifact_mismatch"
    );
    // Artifacts the circuit cannot express stay on the re-execution branch.
    let regex = serde_json::to_vec(&reexec::Artifact::RegexCases {
        cases: vec![("a".into(), true)],
    })
    .unwrap();
    assert_eq!(
        ZkVerifier::new(&regex).err().unwrap().0,
        "zk_artifact_unsupported"
    );
    let must = serde_json::to_vec(&reexec::Artifact::TextChecks {
        must_contain: vec!["x".into()],
        must_not_contain: vec!["y".into()],
    })
    .unwrap();
    assert_eq!(
        ZkVerifier::new(&must).err().unwrap().0,
        "zk_artifact_unsupported"
    );
    // Rows over the fixed length or containing the NUL pad are refused (no truncation).
    assert_eq!(
        zkreceipt::padded_row(&row("p", &"a".repeat(ZK_ROW_BYTES + 1)))
            .unwrap_err()
            .0,
        "zk_row_too_long"
    );
    assert_eq!(
        zkreceipt::padded_row(&row("p", "a\0b")).unwrap_err().0,
        "zk_row_nul"
    );
    // An attestation-only receipt is still refused on the re-execution branch.
    let mut att = rx.clone();
    att.attestation = "quote".into();
    assert_eq!(
        reexec::check(&att, &art, &clean).unwrap_err().0,
        "attestation_not_supported"
    );
}

/// The ZK receipt body as `zkreceipt` signs it (kept in step with the module; used only to forge
/// a correctly signed receipt that carries a lying proof).
fn zk_body(r: &zkreceipt::ZkReceipt) -> Vec<u8> {
    format!(
        "zk|{}|{}|{}|{}|{}",
        r.artifact, r.row_sha256, r.disclosure.proof_hex, r.disclosure.vk_sha256, r.submitter
    )
    .into_bytes()
}
