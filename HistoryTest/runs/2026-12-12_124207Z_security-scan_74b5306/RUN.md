# 2026-12-12_124207Z_security-scan_74b5306 — OSV.dev check of the vendored fast-anything Cargo.lock (52 crates)

- **Date (UTC) / duration:** 2026-12-12T12:42:07Z / 0.4 s
- **Requested by / task or thread:** Plan native tools and integrations for NEXUS (NTI-39)
- **Commit / branch / PR:** 74b53065bb15ddcf55c11a6f598d85186b3f50f3 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

CLAUDE.md section 2 dependency CVE check for the new vendored lockfile; the GitHub Advisory API (/advisories) answers 403 in this session, so OSV.dev querybatch is used instead.

## How it was run

python3 -I scripts/research/osv_cargo_lock.py third_party/fast-anything/Cargo.lock (crate names+versions only are sent).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I scripts/research/osv_cargo_lock.py third_party/fast-anything/Cargo.lock

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124207Z_security-scan_74b5306`
