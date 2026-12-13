# Notes for 2026-12-13_020549Z_pq-sign-osv_8050619

## 2026-12-13 02:06 UTC

Analysis: exit 1 because the root Cargo.lock has 7 packages with OSV advisories (chrono 0.4.45, p521 0.14.0, paste 1.0.15, proc-macro-error 1.0.4, rsa 0.9.10, rustls-pemfile 2.2.0, ttf-parser 0.25.1). All 7 were in the lock before NTI-106 and are already recorded in docs/SECURITY-LOG.md; the Cargo.lock change of NTI-106 adds only the path package nexus-pq-sign. None of the crates NTI-106 uses (aws-lc-rs 1.20.0, aws-lc-sys, ring 0.17.14, sha2, hex, serde, libc 0.2.191, windows-sys 0.61.2) has an advisory. Verdict for NTI-106's dependency set: pass.
