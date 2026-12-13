# 2026-12-13_020549Z_pq-sign-osv_8050619 — NTI-106: OSV.dev check of the root Cargo.lock after adding crates/nexus-pq-sign

- **Date (UTC) / duration:** 2026-12-13T02:05:49Z / 1.6 s
- **Requested by / task or thread:** NTI-106 hybrid signatures
- **Commit / branch / PR:** 80506193b86c1187e3634fd62b24e8aa21cd9eb6 (plus uncommitted changes) / not recorded
- **Area / components under test:** pq-sign-osv (scan test)
- **Machine:** cloud container

## What was tested and why

CLAUDE.md section 2 dependency check for NTI-106: nexus-pq-sign adds no third-party crate (only workspace pins aws-lc-rs 1.20.0, ring 0.17.14, sha2, hex, serde, libc 0.2.191, windows-sys 0.61.2). Every registry package in the root Cargo.lock is queried on OSV.dev to record the advisory state of the lock as committed.

## How it was run

python3 -I scripts/research/osv_cargo_lock.py Cargo.lock (OSV querybatch; only crate names and versions are sent; TLS verification on with the session CA bundle).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 1.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

SSL_CERT_FILE=<CA bundle> python3 -I scripts/research/osv_cargo_lock.py Cargo.lock

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_020549Z_pq-sign-osv_8050619`
