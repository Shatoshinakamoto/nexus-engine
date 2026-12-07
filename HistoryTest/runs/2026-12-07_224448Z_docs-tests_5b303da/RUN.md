# 2026-12-07_224448Z_docs-tests_5b303da — Docs tests after merging main

- **Date (UTC) / duration:** 2026-12-07T22:44:48Z / 1.0 s
- **Requested by / task or thread:** thread: Restructure P2P-AI network for NEXUS nodes
- **Commit / branch / PR:** 5b303da7794b904a4a82e8f928ec0a0d646856f6 / not recorded
- **Area / components under test:** docs-tests (scan test)
- **Machine:** cloud container

## What was tested and why

Docs tests incl. T2-F20-03 after merging the p2pg key removal with main

## How it was run

python3 scripts/docs-tests.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/docs-tests.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_224448Z_docs-tests_5b303da`
