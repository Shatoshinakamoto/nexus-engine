# 2026-12-07_223937Z_docs-tests_37dc0fb — Docs tests incl. T2-F20-03 secret scan

- **Date (UTC) / duration:** 2026-12-07T22:39:37Z / 1.2 s
- **Requested by / task or thread:** thread: Restructure P2P-AI network for NEXUS nodes
- **Commit / branch / PR:** 37dc0fbe860e2657ef3531af54d1ef01e55163e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** docs-tests (scan test)
- **Machine:** cloud container

## What was tested and why

Confirms the private-key scan passes once the p2pg keys are gone

## How it was run

python3 scripts/docs-tests.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 1.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 scripts/docs-tests.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_223937Z_docs-tests_37dc0fb`
