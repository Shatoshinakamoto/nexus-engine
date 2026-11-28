# 2026-11-28_171746Z_docs-coverage_0c003a0 — coverage-audit --check after documenting 11 routes

- **Date (UTC) / duration:** 2026-11-28T17:17:46Z / 1.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0c003a0d3bb2897f27217c9a5fe223a0f566435e (plus uncommitted changes) / not recorded
- **Area / components under test:** docs-coverage (scan test)
- **Machine:** cloud container

## What was tested and why

Route and command documentation coverage audit

## How it was run

python3 -I scripts/coverage-audit.py --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/coverage-audit.py --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_171746Z_docs-coverage_0c003a0`
