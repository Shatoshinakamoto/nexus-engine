//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/evidence_gate.rs
// Purpose: Evidence-Before-Done gate (roadmap D08, audit item #20). A fail-closed
//          verifier that a capability's "done" claim is backed by REAL, verifiable
//          evidence — a passing test run and/or a hash-verified artifact, within a
//          freshness window — before anything may report it as done. It is the
//          missing counterpart to the always-true universal matrix checker the
//          2026-12-19 roadmap audit flagged (finding #8 / #20): with no gate,
//          "done" claims carried no evidence at all.
//
// Trust boundaries / I/O:
//   - Inputs: an untrusted capability id/claim string and a set of caller-supplied
//     `Evidence` records (which may name on-disk files and declared hashes/sizes).
//   - Side effects: reads the named evidence files read-only to re-hash them; it
//     never writes, executes, or follows a claim's instructions.
//   - Output: a `GateVerdict` with an explicit list of reasons when NOT done.
//
// Security controls:
//   - CWE-1068 (integrity / faking security-relevant behaviour): the gate FAILS
//     CLOSED. Missing evidence, a tampered/mismatched hash, a stale record, a test
//     run with any failures or zero passes, or any I/O error all yield "not done".
//     Evidence is re-verified here, never trusted as asserted.
//   - CWE-400 (resource exhaustion): artifact/log hashing reads through a byte cap
//     (`max_hash_bytes`); a file larger than the cap fails closed instead of being
//     slurped into memory.
//   - CWE-367/CWE-59 (TOCTOU / symlink swap): a swapped file simply changes the
//     recomputed hash, so it fails the hash check (fail-closed) rather than being
//     accepted; the gate asserts no path authority of its own (operator-supplied).
//   - CWE-20 (input validation): declared hashes are parsed strictly (64 lowercase
//     hex chars) before use; a malformed hash is rejected, not coerced.
//   - FIPS 180-4 SHA-256 via the vetted `sha2` crate (no home-grown crypto).
//
// Standards: NIST SSDF PW.7 / RV.1 (evidence-based verification, not assertion),
//   NIST SP 800-53 CA-2/CM-4/SI-7 (integrity verification before acceptance),
//   OWASP ASVS V1 (security requirements are verified), CWE-1068/400/367/59/20.
//
// Dependencies: `sha2` (FIPS 180-4 SHA-256, already a workspace dep), `hex`
//   (constant-format encode/decode, already a workspace dep), `serde` (so verdicts
//   and evidence can be recorded/transported alongside the existing receipts).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Default upper bound on bytes hashed from any single evidence file (CWE-400).
/// 512 MiB is generous for logs/artifacts while refusing a device/huge-file read.
pub const DEFAULT_MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;

/// Result of verifying a single piece of evidence: either verified, or rejected with
/// a human-readable reason (which never contains secrets — only kinds, labels, ids).
#[derive(Debug, Clone, PartialEq, Eq)]
enum EvidenceCheck {
    /// A verified passing test run.
    PassingTest,
    /// A verified (hash- and size-matched, fresh) artifact.
    VerifiedArtifact,
    /// Rejected; the string says why (no secrets).
    Rejected(String),
}

/// A recorded test run offered as evidence.
///
/// Verified only when `passed > 0`, `failed == 0`, the record is within the policy's
/// freshness window, and — if `log_sha256` is set — the log file on disk re-hashes to
/// exactly that digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestRunEvidence {
    /// Test suite / command identifier (e.g. "cargo test -p nexus-ollama --lib").
    pub suite: String,
    /// Count of passing tests. A verified run requires `passed > 0`.
    pub passed: u64,
    /// Count of failing tests. A verified run requires `failed == 0` (fail-closed).
    pub failed: u64,
    /// Count of skipped/ignored tests (informational; does not pass or fail the gate).
    pub skipped: u64,
    /// Unix seconds when the run was recorded (used for the freshness check).
    pub recorded_at_unix: u64,
    /// Optional path to the captured log. When `log_sha256` is `Some`, this must be
    /// present and must re-hash to that digest.
    pub log_path: Option<PathBuf>,
    /// Optional expected SHA-256 (64 lowercase hex) of the log file.
    pub log_sha256: Option<String>,
}

/// A build/test output offered as evidence (e.g. a HistoryTest results file).
///
/// Verified only when the file at `path` exists, is at most the policy byte cap,
/// matches `expected_len` when set, re-hashes to `expected_sha256`, and the record
/// is within the freshness window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEvidence {
    /// Short label for the artifact (no secrets), e.g. "oracle-vectors".
    pub label: String,
    /// Path to the artifact file on disk (read-only, re-hashed here).
    pub path: PathBuf,
    /// Expected SHA-256 of the file contents, 64 lowercase hex chars.
    pub expected_sha256: String,
    /// Optional expected byte length; when set it must match exactly.
    pub expected_len: Option<u64>,
    /// Unix seconds when the artifact was recorded (used for the freshness check).
    pub recorded_at_unix: u64,
}

/// One piece of evidence for a "done" claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    /// A recorded test run.
    Test(TestRunEvidence),
    /// A hash-verified artifact file.
    Artifact(ArtifactEvidence),
}

/// Policy a claim must satisfy to be gated as done. All thresholds fail closed: a
/// claim with no evidence never passes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePolicy {
    /// Minimum number of *verified passing* test runs required.
    pub min_passing_test_runs: usize,
    /// Minimum number of *verified* artifacts required.
    pub min_verified_artifacts: usize,
    /// Optional freshness window in seconds. When set, any evidence recorded more
    /// than this many seconds before `now_unix` (or dated in the future) is rejected.
    pub max_age_secs: Option<u64>,
    /// Upper bound on bytes hashed from any one evidence file (CWE-400).
    pub max_hash_bytes: u64,
}

impl Default for GatePolicy {
    /// A sensible default: at least one passing test run AND one verified artifact,
    /// recorded within 30 days, files capped at [`DEFAULT_MAX_HASH_BYTES`].
    fn default() -> Self {
        GatePolicy {
            min_passing_test_runs: 1,
            min_verified_artifacts: 1,
            max_age_secs: Some(30 * 24 * 3600),
            max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        }
    }
}

impl GatePolicy {
    /// A test-only policy: require at least one passing test run, no artifact, no age
    /// bound. Useful for pure-logic capabilities with no file artifact to point at.
    pub fn tests_only(min_passing_test_runs: usize) -> Self {
        GatePolicy {
            min_passing_test_runs,
            min_verified_artifacts: 0,
            max_age_secs: None,
            max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        }
    }
}

/// The gate's decision for one claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateVerdict {
    /// The capability id / claim text this verdict is for.
    pub claim: String,
    /// `true` only when every policy minimum was met with verified evidence.
    pub done: bool,
    /// Count of verified passing test runs that counted toward the policy.
    pub verified_test_runs: usize,
    /// Count of verified artifacts that counted toward the policy.
    pub verified_artifacts: usize,
    /// Why the claim is not done (empty when `done`). Never contains secrets.
    pub reasons: Vec<String>,
}

/// Parse a strict SHA-256 hex digest: exactly 64 lowercase hex chars (CWE-20).
///
/// Returns the decoded 32 bytes, or an error string on any deviation. Rejecting a
/// malformed digest (rather than coercing it) keeps a typo'd or attacker-chosen hash
/// from silently weakening the check.
fn parse_sha256_hex(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("sha256 must be exactly 64 lowercase hex chars".to_string());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| "sha256 hex decode failed".to_string())?;
    Ok(out)
}

/// Re-hash a file read-only through a byte cap, returning `(sha256_bytes, len)`.
///
/// # Security
/// - CWE-400: reads at most `max_hash_bytes` + 1; a larger file is an error (fail
///   closed) rather than an unbounded read.
/// - The file is opened read-only; the gate never writes or executes it. A swapped
///   file (CWE-367/59) changes the digest and so fails the caller's hash comparison.
fn hash_file_capped(path: &Path, max_hash_bytes: u64) -> Result<([u8; 32], u64), String> {
    let file = File::open(path).map_err(|e| format!("open failed: {}", io_kind(&e)))?;
    // Read through a hard cap: take(cap+1) so an over-cap file is detectable.
    let mut limited = file.take(max_hash_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| format!("read failed: {}", io_kind(&e)))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_hash_bytes {
            return Err(format!("file exceeds max_hash_bytes ({max_hash_bytes})"));
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((digest, total))
}

/// Map an I/O error to a non-sensitive kind string (never leak the full path/errno).
fn io_kind(e: &std::io::Error) -> String {
    format!("{:?}", e.kind())
}

/// Within the freshness window? `None` window = always fresh. Future-dated records
/// (clock skew or forgery) are rejected as not fresh (fail-closed).
fn is_fresh(recorded_at_unix: u64, now_unix: u64, max_age_secs: Option<u64>) -> bool {
    match max_age_secs {
        None => recorded_at_unix <= now_unix.saturating_add(60), // allow 60s clock skew forward
        Some(max) => {
            recorded_at_unix <= now_unix.saturating_add(60)
                && now_unix.saturating_sub(recorded_at_unix) <= max
        }
    }
}

/// Verify one test-run evidence record against the policy.
fn check_test(ev: &TestRunEvidence, now_unix: u64, policy: &GatePolicy) -> EvidenceCheck {
    if ev.passed == 0 {
        return EvidenceCheck::Rejected(format!("test '{}': no passing tests", ev.suite));
    }
    if ev.failed != 0 {
        return EvidenceCheck::Rejected(format!(
            "test '{}': {} failing test(s)",
            ev.suite, ev.failed
        ));
    }
    if !is_fresh(ev.recorded_at_unix, now_unix, policy.max_age_secs) {
        return EvidenceCheck::Rejected(format!("test '{}': stale or future-dated", ev.suite));
    }
    // If a log hash is declared, the log must exist and re-hash to it.
    if let Some(expected) = &ev.log_sha256 {
        let path = match &ev.log_path {
            Some(p) => p,
            None => {
                return EvidenceCheck::Rejected(format!(
                    "test '{}': log_sha256 set but no log_path",
                    ev.suite
                ))
            }
        };
        let expected = match parse_sha256_hex(expected) {
            Ok(b) => b,
            Err(e) => return EvidenceCheck::Rejected(format!("test '{}': {e}", ev.suite)),
        };
        match hash_file_capped(path, policy.max_hash_bytes) {
            Ok((got, _)) if got == expected => EvidenceCheck::PassingTest,
            Ok(_) => EvidenceCheck::Rejected(format!("test '{}': log hash mismatch", ev.suite)),
            Err(e) => EvidenceCheck::Rejected(format!("test '{}': log {e}", ev.suite)),
        }
    } else {
        EvidenceCheck::PassingTest
    }
}

/// Verify one artifact evidence record against the policy.
fn check_artifact(ev: &ArtifactEvidence, now_unix: u64, policy: &GatePolicy) -> EvidenceCheck {
    if !is_fresh(ev.recorded_at_unix, now_unix, policy.max_age_secs) {
        return EvidenceCheck::Rejected(format!("artifact '{}': stale or future-dated", ev.label));
    }
    let expected = match parse_sha256_hex(&ev.expected_sha256) {
        Ok(b) => b,
        Err(e) => return EvidenceCheck::Rejected(format!("artifact '{}': {e}", ev.label)),
    };
    let (got, len) = match hash_file_capped(&ev.path, policy.max_hash_bytes) {
        Ok(v) => v,
        Err(e) => return EvidenceCheck::Rejected(format!("artifact '{}': {e}", ev.label)),
    };
    if let Some(expected_len) = ev.expected_len {
        if len != expected_len {
            return EvidenceCheck::Rejected(format!(
                "artifact '{}': length mismatch (got {len}, expected {expected_len})",
                ev.label
            ));
        }
    }
    if got != expected {
        return EvidenceCheck::Rejected(format!("artifact '{}': hash mismatch", ev.label));
    }
    EvidenceCheck::VerifiedArtifact
}

/// Evaluate the Evidence-Before-Done gate for one claim.
///
/// # Parameters
/// - `claim`: the capability id or "done" claim under test (opaque; never executed).
/// - `evidence`: the records offered in support. An empty slice can never pass.
/// - `now_unix`: current time in Unix seconds, for the freshness check.
/// - `policy`: the thresholds and caps to enforce.
///
/// # Returns
/// A [`GateVerdict`]. `done` is `true` only when the number of *verified* passing test
/// runs and *verified* artifacts both meet the policy minimums and no evidence was
/// rejected for a reason that matters to the thresholds.
///
/// # Security
/// Fails closed in every uncertain case (missing/short/oversized/mismatched file,
/// failing or empty test run, stale record, malformed hash, any I/O error). Evidence
/// is re-verified here; a claim's own assertion of "done" is never sufficient.
pub fn evaluate_done_gate(
    claim: &str,
    evidence: &[Evidence],
    now_unix: u64,
    policy: &GatePolicy,
) -> GateVerdict {
    let mut verified_test_runs = 0usize;
    let mut verified_artifacts = 0usize;
    let mut reasons: Vec<String> = Vec::new();

    for ev in evidence {
        let check = match ev {
            Evidence::Test(t) => check_test(t, now_unix, policy),
            Evidence::Artifact(a) => check_artifact(a, now_unix, policy),
        };
        match check {
            EvidenceCheck::PassingTest => verified_test_runs += 1,
            EvidenceCheck::VerifiedArtifact => verified_artifacts += 1,
            EvidenceCheck::Rejected(why) => reasons.push(why),
        }
    }

    if verified_test_runs < policy.min_passing_test_runs {
        reasons.push(format!(
            "need {} verified passing test run(s), have {}",
            policy.min_passing_test_runs, verified_test_runs
        ));
    }
    if verified_artifacts < policy.min_verified_artifacts {
        reasons.push(format!(
            "need {} verified artifact(s), have {}",
            policy.min_verified_artifacts, verified_artifacts
        ));
    }

    // Done ONLY when thresholds are met. (Rejected-evidence reasons alone do not block
    // a claim whose remaining verified evidence still meets the thresholds, but the
    // unmet-threshold reasons above are what actually gate it — fail closed.)
    let thresholds_met = verified_test_runs >= policy.min_passing_test_runs
        && verified_artifacts >= policy.min_verified_artifacts;

    GateVerdict {
        claim: claim.to_string(),
        done: thresholds_met,
        verified_test_runs,
        verified_artifacts,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }

    fn tmp_file(name: &str, contents: &[u8]) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("evgate_{}_{}", std::process::id(), name));
        let mut f = File::create(&p).unwrap();
        f.write_all(contents).unwrap();
        f.sync_all().unwrap();
        p
    }

    const NOW: u64 = 1_765_000_000; // a fixed "now" for deterministic freshness tests

    #[test]
    fn empty_evidence_is_never_done() {
        // The core of audit finding #8/#20: a bare claim with no evidence must not pass.
        let v = evaluate_done_gate("CAP-X done", &[], NOW, &GatePolicy::default());
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("test run")));
        assert!(v.reasons.iter().any(|r| r.contains("artifact")));
    }

    #[test]
    fn passing_test_and_verified_artifact_passes() {
        let contents = b"oracle vectors: all 9 IQ formats match ggml\n";
        let path = tmp_file("art_ok.txt", contents);
        let evidence = vec![
            Evidence::Test(TestRunEvidence {
                suite: "cargo test iq_oracle".into(),
                passed: 1,
                failed: 0,
                skipped: 0,
                recorded_at_unix: NOW - 10,
                log_path: None,
                log_sha256: None,
            }),
            Evidence::Artifact(ArtifactEvidence {
                label: "oracle-vectors".into(),
                path: path.clone(),
                expected_sha256: sha256_hex(contents),
                expected_len: Some(contents.len() as u64),
                recorded_at_unix: NOW - 10,
            }),
        ];
        let v = evaluate_done_gate("CAP-IQ done", &evidence, NOW, &GatePolicy::default());
        assert!(v.done, "reasons: {:?}", v.reasons);
        assert_eq!(v.verified_test_runs, 1);
        assert_eq!(v.verified_artifacts, 1);
        assert!(v.reasons.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn failing_test_run_fails_closed() {
        let ev = vec![Evidence::Test(TestRunEvidence {
            suite: "suite".into(),
            passed: 42,
            failed: 1, // any failure => not a passing run
            skipped: 0,
            recorded_at_unix: NOW,
            log_path: None,
            log_sha256: None,
        })];
        let v = evaluate_done_gate("c", &ev, NOW, &GatePolicy::tests_only(1));
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("failing test")));
    }

    #[test]
    fn zero_passing_test_run_fails_closed() {
        let ev = vec![Evidence::Test(TestRunEvidence {
            suite: "suite".into(),
            passed: 0,
            failed: 0,
            skipped: 5,
            recorded_at_unix: NOW,
            log_path: None,
            log_sha256: None,
        })];
        let v = evaluate_done_gate("c", &ev, NOW, &GatePolicy::tests_only(1));
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("no passing tests")));
    }

    #[test]
    fn artifact_hash_mismatch_fails_closed() {
        let path = tmp_file("art_bad.txt", b"real contents");
        let ev = vec![Evidence::Artifact(ArtifactEvidence {
            label: "a".into(),
            path: path.clone(),
            expected_sha256: sha256_hex(b"different contents"), // wrong hash
            expected_len: None,
            recorded_at_unix: NOW,
        })];
        let policy = GatePolicy {
            min_passing_test_runs: 0,
            min_verified_artifacts: 1,
            max_age_secs: None,
            max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        };
        let v = evaluate_done_gate("c", &ev, NOW, &policy);
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("hash mismatch")));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn artifact_length_mismatch_fails_closed() {
        let contents = b"abc";
        let path = tmp_file("art_len.txt", contents);
        let ev = vec![Evidence::Artifact(ArtifactEvidence {
            label: "a".into(),
            path: path.clone(),
            expected_sha256: sha256_hex(contents),
            expected_len: Some(999), // wrong length
            recorded_at_unix: NOW,
        })];
        let policy = GatePolicy {
            min_passing_test_runs: 0,
            min_verified_artifacts: 1,
            max_age_secs: None,
            max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        };
        let v = evaluate_done_gate("c", &ev, NOW, &policy);
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("length mismatch")));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn missing_artifact_file_fails_closed() {
        let ev = vec![Evidence::Artifact(ArtifactEvidence {
            label: "gone".into(),
            path: PathBuf::from("/nonexistent/evgate/does-not-exist.bin"),
            expected_sha256: sha256_hex(b"x"),
            expected_len: None,
            recorded_at_unix: NOW,
        })];
        let policy = GatePolicy {
            min_passing_test_runs: 0,
            min_verified_artifacts: 1,
            max_age_secs: None,
            max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        };
        let v = evaluate_done_gate("c", &ev, NOW, &policy);
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("open failed")));
    }

    #[test]
    fn stale_evidence_fails_closed() {
        let ev = vec![Evidence::Test(TestRunEvidence {
            suite: "old".into(),
            passed: 1,
            failed: 0,
            skipped: 0,
            recorded_at_unix: NOW - 10_000,
            log_path: None,
            log_sha256: None,
        })];
        let policy = GatePolicy {
            min_passing_test_runs: 1,
            min_verified_artifacts: 0,
            max_age_secs: Some(3600),
            max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        };
        let v = evaluate_done_gate("c", &ev, NOW, &policy);
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("stale")));
    }

    #[test]
    fn future_dated_evidence_fails_closed() {
        let ev = vec![Evidence::Test(TestRunEvidence {
            suite: "future".into(),
            passed: 1,
            failed: 0,
            skipped: 0,
            recorded_at_unix: NOW + 100_000, // dated well in the future
            log_path: None,
            log_sha256: None,
        })];
        let v = evaluate_done_gate("c", &ev, NOW, &GatePolicy::tests_only(1));
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("future")));
    }

    #[test]
    fn oversized_file_fails_closed() {
        let path = tmp_file("art_big.txt", &vec![7u8; 4096]);
        let ev = vec![Evidence::Artifact(ArtifactEvidence {
            label: "big".into(),
            path: path.clone(),
            expected_sha256: sha256_hex(&vec![7u8; 4096]),
            expected_len: None,
            recorded_at_unix: NOW,
        })];
        let policy = GatePolicy {
            min_passing_test_runs: 0,
            min_verified_artifacts: 1,
            max_age_secs: None,
            max_hash_bytes: 1024, // smaller than the file
        };
        let v = evaluate_done_gate("c", &ev, NOW, &policy);
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("max_hash_bytes")));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn malformed_hash_fails_closed() {
        let path = tmp_file("art_hash.txt", b"data");
        for bad in ["TOOSHORT", &"g".repeat(64), &"A".repeat(64)] {
            let ev = vec![Evidence::Artifact(ArtifactEvidence {
                label: "h".into(),
                path: path.clone(),
                expected_sha256: bad.to_string(),
                expected_len: None,
                recorded_at_unix: NOW,
            })];
            let policy = GatePolicy {
                min_passing_test_runs: 0,
                min_verified_artifacts: 1,
                max_age_secs: None,
                max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
            };
            let v = evaluate_done_gate("c", &ev, NOW, &policy);
            assert!(!v.done, "bad hash {bad} should fail");
            assert!(v.reasons.iter().any(|r| r.contains("hex")));
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn log_hash_is_verified_when_declared() {
        let log = b"test log: ok\n";
        let path = tmp_file("log_ok.txt", log);
        // Correct log hash -> passes.
        let ev_ok = vec![Evidence::Test(TestRunEvidence {
            suite: "s".into(),
            passed: 3,
            failed: 0,
            skipped: 0,
            recorded_at_unix: NOW,
            log_path: Some(path.clone()),
            log_sha256: Some(sha256_hex(log)),
        })];
        assert!(evaluate_done_gate("c", &ev_ok, NOW, &GatePolicy::tests_only(1)).done);

        // Wrong log hash -> fails closed.
        let ev_bad = vec![Evidence::Test(TestRunEvidence {
            suite: "s".into(),
            passed: 3,
            failed: 0,
            skipped: 0,
            recorded_at_unix: NOW,
            log_path: Some(path.clone()),
            log_sha256: Some(sha256_hex(b"tampered")),
        })];
        let v = evaluate_done_gate("c", &ev_bad, NOW, &GatePolicy::tests_only(1));
        assert!(!v.done);
        assert!(v.reasons.iter().any(|r| r.contains("log hash mismatch")));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn verdict_serde_roundtrips() {
        let v = GateVerdict {
            claim: "CAP".into(),
            done: false,
            verified_test_runs: 0,
            verified_artifacts: 0,
            reasons: vec!["need 1 verified passing test run(s), have 0".into()],
        };
        let json = serde_json::to_string(&v).unwrap();
        let back: GateVerdict = serde_json::from_str(&json).unwrap();
        assert_eq!(v, back);
    }
}
