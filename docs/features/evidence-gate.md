# Evidence-Before-Done gate (`evidence_gate`)

## Overview

Roadmap item **D08** calls for an "Evidence-Before-Done Gate Verifier". The 2026-12-19 roadmap
audit found it **missing** (summary item #20): combined with the always-true universal-matrix
checker, *nothing gated a "done" claim* — a capability could be marked done with no evidence at all.

`crates/nexus-runtime/src/evidence_gate.rs` is that gate. Given a capability claim and a set of
evidence records, it returns a **fail-closed** verdict: "done" only when the evidence is real,
fresh, and hash-verified against what is actually on disk.

## What it solves

- **Integrity of status.** A claim is "done" only when backed by a *verified* passing test run
  and/or a *verified* artifact. Assertion alone is never enough — the gate re-checks every record.
- **Tamper evidence.** Declared artifact/log hashes are recomputed from the files; a swapped or
  edited file changes the digest and fails the check.
- **Freshness.** Stale or future-dated records are rejected, so an old green run cannot vouch for
  current code.

## How it works

```mermaid
flowchart TD
  A[claim + evidence + now + policy] --> B{for each evidence}
  B -->|TestRun| C[passed>0 && failed==0 && fresh && log hash matches?]
  B -->|Artifact| D[fresh && size matches && file re-hashes to expected?]
  C -->|yes| E[count verified test run]
  C -->|no| R[reason: rejected]
  D -->|yes| F[count verified artifact]
  D -->|no| R
  E --> G{counts >= policy minimums?}
  F --> G
  G -->|yes| H[done = true]
  G -->|no| I[done = false, reasons listed]
```

Public API:

```rust
use nexus_runtime::evidence_gate::{
    evaluate_done_gate, Evidence, TestRunEvidence, ArtifactEvidence, GatePolicy,
};

let verdict = evaluate_done_gate(claim, &evidence, now_unix, &GatePolicy::default());
if verdict.done { /* safe to report done */ }
else { /* verdict.reasons says exactly what is missing */ }
```

- `GatePolicy::default()` — at least one verified passing test run **and** one verified artifact,
  recorded within 30 days, files capped at 512 MiB.
- `GatePolicy::tests_only(n)` — `n` passing test runs, no artifact, no age bound (for pure-logic
  capabilities with no file artifact to point at).
- A `TestRunEvidence` is verified only when `passed > 0`, `failed == 0`, it is fresh, and — if
  `log_sha256` is set — the log file re-hashes to it.
- An `ArtifactEvidence` is verified only when the file exists, is within the byte cap, matches
  `expected_len` (when set), re-hashes to `expected_sha256`, and is fresh.

## How it is secure

Threat model: the claim and evidence come from an untrusted caller; the files may be swapped.

- **CWE-1068 (faking security-relevant behaviour):** the gate fails closed on every uncertain case —
  no evidence, a failing/empty test run, a stale or future-dated record, a missing/short/oversized
  file, a hash or length mismatch, a malformed digest, or any I/O error. Evidence is re-verified,
  never trusted as asserted.
- **CWE-400 (resource exhaustion):** files are hashed through a byte cap (`max_hash_bytes`); a file
  larger than the cap fails closed instead of being read into memory.
- **CWE-367 / CWE-59 (TOCTOU / symlink swap):** a swapped or symlinked file changes the recomputed
  digest, so it fails the hash check rather than being accepted. The gate claims no path authority of
  its own (the operator supplies the path).
- **CWE-20 (input validation):** declared SHA-256 digests are parsed strictly (exactly 64 lowercase
  hex chars) before use; a malformed digest is rejected, not coerced.
- Crypto: FIPS 180-4 SHA-256 via the vetted `sha2` crate — no home-grown crypto.
- Error strings carry only kinds, labels and ids — never file contents, full paths or secrets
  (CWE-532 / CWE-200).

Standards: NIST SSDF **PW.7 / RV.1** (verification by evidence, not assertion), NIST SP 800-53
**CA-2 / CM-4 / SI-7** (integrity verification before acceptance), OWASP **ASVS V1**, CWE-1068 /
400 / 367 / 59 / 20.

## How to use it

Record the result of a real test run and the artifact it produced, then gate the claim:

```rust
let evidence = vec![
    Evidence::Test(TestRunEvidence {
        suite: "cargo test -p nexus-ollama --test iq_oracle".into(),
        passed: 1, failed: 0, skipped: 0,
        recorded_at_unix: now, log_path: None, log_sha256: None,
    }),
    Evidence::Artifact(ArtifactEvidence {
        label: "iq-oracle-vectors".into(),
        path: "crates/nexus-ollama/tests/iq_oracle_vectors.jsonl".into(),
        expected_sha256: "<64 hex>".into(),
        expected_len: Some(27480),
        recorded_at_unix: now,
    }),
];
let v = evaluate_done_gate("Format-GGUF-IQ1-IQ3", &evidence, now, &GatePolicy::default());
assert!(v.done);
```

## Dependencies

- `sha2` (FIPS 180-4 SHA-256), `hex` (strict encode/decode), `serde` + `serde_json` (records and
  verdicts serialize alongside the existing receipts). All are existing workspace dependencies; no
  new crate was added. CVE status: checked at the knowledge cutoff (no known advisories for these
  pinned versions); run `cargo audit` / `osv-scanner` for a live check.

## Limitations & known risks

- The gate verifies evidence; it does not *run* tests or *produce* artifacts. The caller records a
  real run's counts and the artifact's true hash. (A caller that lies about `passed`/`failed` without
  a log hash is trusted on those counts; set `log_sha256` to bind the counts to a captured log.)
- It is a library building block. It is **not yet wired** into the universal-matrix receipt emitter
  (`universal_matrix.rs`); that integration is deferred until the held security PR #503 — which also
  edits `universal_matrix.rs` — merges, to avoid a conflicting edit. Follow-up: have the matrix
  receipt carry a gate verdict instead of an always-true flag.

## Troubleshooting

- Verdict `done == false` with "need N verified … have M": the evidence did not meet a policy
  minimum; read `reasons` for the per-record rejections (hash mismatch, stale, missing file, …).
- "file exceeds max_hash_bytes": raise `GatePolicy::max_hash_bytes` for a legitimately large
  artifact, or point at a smaller results file.

## Verification

- `cargo +stable test -p nexus-runtime --lib evidence_gate` — 13 tests: empty evidence never passes;
  passing test + verified artifact passes; failing / zero-pass test, hash mismatch, length mismatch,
  missing file, stale, future-dated, oversized, malformed-hash all fail closed; declared log hash is
  verified; verdict serde round-trips.
- `cargo +stable fmt -p nexus-runtime -- --check` and
  `cargo +stable clippy -p nexus-runtime --all-targets -- -D warnings` — clean.
