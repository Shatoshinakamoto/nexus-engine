# 2026-12-12_124126Z_security-scan_74b5306 — advisory + KEV + secret scan of all lockfiles incl. vendored fast-anything Cargo.lock

- **Date (UTC) / duration:** 2026-12-12T12:41:26Z / 22.3 s
- **Requested by / task or thread:** Plan native tools and integrations for NEXUS (NTI-39)
- **Commit / branch / PR:** 74b53065bb15ddcf55c11a6f598d85186b3f50f3 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

UNX-SEC-11 scan after vendoring fast-anything 1.8.2 (new lockfile third_party/fast-anything/Cargo.lock), per CLAUDE.md section 2.

## How it was run

python3 scripts/advisory-scan.py (live gh advisories with 30-day cache, KEV snapshot, lockfile secret patterns).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/advisory-scan.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124126Z_security-scan_74b5306`
