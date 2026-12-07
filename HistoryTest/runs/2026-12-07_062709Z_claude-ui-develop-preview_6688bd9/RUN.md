# 2026-12-07_062709Z_claude-ui-develop-preview_6688bd9 — Develop compare click-through (DEV-17)

- **Date (UTC) / duration:** 2026-12-07T06:27:09Z / 15.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6688bd941d8a81625f0454b251c15d0245bcc1ed (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Vite preview (mock bridge): Compare button, model picker, two answers with receipts, Use this one swaps answer and model

## How it was run

Chromium headless; script archived in artifacts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 15.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6688bd941d8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run/01-compare.png`: result file
- `results/run/02-used.png`: result file
- `results/run/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_062709Z_claude-ui-develop-preview_6688bd9`
