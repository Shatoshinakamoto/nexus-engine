# 2026-12-07_065528Z_claude-ui-develop-preview_f0504e3 — Develop task cards with diffs click-through (DEV-19)

- **Date (UTC) / duration:** 2026-12-07T06:55:28Z / 15.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f0504e3f84aad388ed15649f443bb71d9987a3e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Vite preview (mock bridge): attach demo folder, demo model proposes README change, diff shown, Keep saves via workspace.apply, Undo restores

## How it was run

Chromium headless; script archived in artifacts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 15.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f0504e3f84aa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run/01-review.png`: result file
- `results/run/02-kept.png`: result file
- `results/run/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065528Z_claude-ui-develop-preview_f0504e3`
