// =============================================================================
// File: crates/nexus-zk-audit/tests/fourth_mode_zk_disclosure.rs
// @security NIST SP 800-53 SC-13 / SA-11, NIST SSDF PW.8, CWE-20 / CWE-200 / CWE-345
// Purpose: FM-V evidence for CAP-396 (zero-knowledge selective disclosure of audit findings). A real Groth16 setup,
//          proof and verification over BLS12-381 for a CWE-120 pattern check on 512-byte C files: a clean file
//          proves "pass", a file with a hidden strcpy proves "fail", and every forgery (flipped verdict, other
//          digest, false claim, other verifier's key, damaged proof) is refused. Run in release (proving a ~0.4M
//          constraint circuit in a debug build takes far too long):
//            cargo test --release -p nexus-zk-audit --test fourth_mode_zk_disclosure
// Inputs: synthetic C sources built here (no secrets, no real code).
// Dependencies: the crate under test only.
// =============================================================================

use nexus_zk_audit::*;

const LEN: usize = 512;

/// Pads a C source to exactly LEN bytes with a trailing comment.
fn c_file(body: &str) -> Vec<u8> {
    let mut v = body.as_bytes().to_vec();
    assert!(v.len() + 6 <= LEN);
    v.extend_from_slice(b"\n/* ");
    while v.len() < LEN - 3 {
        v.push(b'.');
    }
    v.extend_from_slice(b" */");
    assert_eq!(v.len(), LEN);
    v
}

const CLEAN: &str = "#include <string.h>\n#include <stdio.h>\n\n/* proprietary: customer key derivation, do not share */\nstatic int derive_slot(const char *src, char *dst, size_t cap) {\n    if (cap == 0) return -1;\n    snprintf(dst, cap, \"%s\", src);\n    return (int)strnlen(dst, cap);\n}\n";
const DIRTY: &str = "#include <string.h>\n#include <stdio.h>\n\n/* proprietary: customer key derivation, do not share */\nstatic int derive_slot(const char *src, char *dst, size_t cap) {\n    if (cap == 0) return -1;\n    strcpy(dst, src);\n    return (int)strnlen(dst, cap);\n}\n";

/// CAP-396: a real Groth16 (BLS12-381) proof discloses only a CWE-120 check's verdict, the file length and its SHA-256 digest: clean and violating files prove pass and fail, the package carries no source bytes, two proofs of one file differ (randomized), and flipped verdicts, other digests, false claims, foreign verifying keys and damaged proofs are all refused.
#[test]
fn cap396_zero_knowledge_disclosure_of_a_cwe_check() {
    let rule = CweRule::cwe_120();
    let clean = c_file(CLEAN);
    let dirty = c_file(DIRTY);
    assert!(!rule.violated_by(&clean) && rule.violated_by(&dirty));
    let t = std::time::Instant::now();
    let setup = setup(&rule, LEN).unwrap();
    eprintln!(
        "CAP-396 setup {:.1} s, constraints {}",
        t.elapsed().as_secs_f64(),
        constraint_count(&rule, LEN).unwrap()
    );

    let t = std::time::Instant::now();
    let pass = prove(&setup, &clean).unwrap();
    eprintln!("CAP-396 prove {:.1} s", t.elapsed().as_secs_f64());
    let fail = prove(&setup, &dirty).unwrap();
    assert_eq!(
        (pass.verdict.as_str(), fail.verdict.as_str()),
        ("pass", "fail")
    );
    let t = std::time::Instant::now();
    assert_eq!(verify(&setup, &pass).unwrap(), false);
    eprintln!("CAP-396 verify {:.3} s", t.elapsed().as_secs_f64());
    assert_eq!(verify(&setup, &fail).unwrap(), true);

    // Disclosure: the package (as sent) holds no run of source bytes; the digest is the real one.
    let wire = serde_json::to_string(&fail).unwrap();
    for line in DIRTY.lines().filter(|l| l.len() >= 12) {
        assert!(!wire.contains(line.trim()), "source line leaked: {line}");
    }
    assert!(!wire.contains("proprietary") && !wire.contains("derive_slot"));
    use sha2::Digest;
    assert_eq!(fail.file_sha256, hex::encode(sha2::Sha256::digest(&dirty)));
    // Randomized proofs: the same file proved twice gives different proof bytes, both valid.
    let again = prove(&setup, &clean).unwrap();
    assert_ne!(again.proof_hex, pass.proof_hex);
    assert_eq!(verify(&setup, &again).unwrap(), false);

    // Forgeries.
    let mut flipped = fail.clone();
    flipped.verdict = "pass".into();
    assert!(
        verify(&setup, &flipped).is_err(),
        "flipped verdict accepted"
    );
    let mut other_digest = fail.clone();
    other_digest.file_sha256 = pass.file_sha256.clone();
    assert!(
        verify(&setup, &other_digest).is_err(),
        "proof moved to another file accepted"
    );
    let lie = prove_claim(&setup, &dirty, false).unwrap();
    assert_eq!(lie.verdict, "pass");
    assert!(verify(&setup, &lie).is_err(), "false 'pass' claim accepted");
    let mut damaged = pass.clone();
    let mut pb = hex::decode(&damaged.proof_hex).unwrap();
    pb[100] ^= 1;
    damaged.proof_hex = hex::encode(pb);
    assert!(verify(&setup, &damaged).is_err(), "damaged proof accepted");
    // A prover who ran their own setup (and so may know its trapdoor) is refused by the verifier's key check, and
    // their proof does not verify under the verifier's key either.
    let own = nexus_zk_audit::setup(&rule, LEN).unwrap();
    let foreign = prove(&own, &clean).unwrap();
    assert!(matches!(verify(&setup, &foreign), Err(ZkError::Mismatch)));
    let mut relabelled = foreign.clone();
    relabelled.vk_sha256 = pass.vk_sha256.clone();
    assert!(
        verify(&setup, &relabelled).is_err(),
        "proof under a foreign key accepted"
    );

    // Malformed packages are refused before any curve arithmetic (CWE-20).
    let mut bad = pass.clone();
    bad.proof_hex.push_str("00");
    assert!(matches!(verify(&setup, &bad), Err(ZkError::Malformed(_))));
    let mut bad = pass.clone();
    bad.verdict = "maybe".into();
    assert!(matches!(verify(&setup, &bad), Err(ZkError::Malformed(_))));
    let mut bad = pass.clone();
    bad.rule.patterns.pop();
    assert!(matches!(verify(&setup, &bad), Err(ZkError::Mismatch)));
    assert!(matches!(
        prove(&setup, &clean[..LEN - 1]),
        Err(ZkError::FileSize)
    ));
    assert!(matches!(
        nexus_zk_audit::setup(&rule, MAX_FILE_BYTES + 1),
        Err(ZkError::FileSize)
    ));
    let mut r = rule.clone();
    r.cwe = "CWE-12a".into();
    assert!(r.validate().is_err());
}
