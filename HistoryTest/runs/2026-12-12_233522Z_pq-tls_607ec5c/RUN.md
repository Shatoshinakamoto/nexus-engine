# 2026-12-12_233522Z_pq-tls_607ec5c — OSV.dev check of the root Cargo.lock after NTI-92 (aws-lc-rs added)

- **Date (UTC) / duration:** 2026-12-12T23:35:22Z / not recorded
- **Requested by / task or thread:** thread: Add post-quantum signatures to NEXUS (NTI-91, NTI-92)
- **Commit / branch / PR:** 607ec5c6 / not recorded
- **Area / components under test:** pq-tls (scan test)
- **Machine:** cloud container

## What was tested and why

Supply-chain check (CLAUDE.md section 2) of every crates.io package in the root Cargo.lock after adding aws-lc-rs 1.20.0 (TLS provider and ML-DSA-65). New packages vs main: aws-lc-rs 1.20.0, aws-lc-sys 0.48.0, cmake, dunce (build-time) and the path crate nexus-tls.

## How it was run

python3 scripts/research/osv_cargo_lock.py Cargo.lock (OSV.dev querybatch; only crate names and versions sent).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

927 packages checked, 7 with advisories, all pre-existing on main and none in the new packages: chrono 0.4.45, p521 0.14.0, paste 1.0.15, proc-macro-error 1.0.4, rsa 0.9.10, rustls-pemfile 2.2.0, ttf-parser 0.25.1. aws-lc-rs 1.20.0 and aws-lc-sys 0.48.0: no advisories.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Exit code 1 means advisories exist somewhere in the lock (pre-existing); none introduced by this change.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/research/osv_cargo_lock.py Cargo.lock

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/root-lock.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/new-packages.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_233522Z_pq-tls_607ec5c`
