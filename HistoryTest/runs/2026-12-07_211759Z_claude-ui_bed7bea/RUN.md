# 2026-12-07_211759Z_claude-ui_bed7bea — claude-ui unit tests for the desktop plan review

- **Date (UTC) / duration:** 2026-12-07T21:17:59Z / 14.7 s
- **Requested by / task or thread:** Finish desktop redesign and release checklists
- **Commit / branch / PR:** bed7bead90c5af0b37fdbac5eb8e7146d096ddeb (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Evidence for the desktop plan rows marked done on 2026-12-07 (PR 1 shared UI, phase 11 Models view tags DR-01..08/DR-28).

## How it was run

npm ci --ignore-scripts, then npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 356, failed 0, skipped 1 (tests); exit code 0; duration 14.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci --ignore-scripts && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211759Z_claude-ui_bed7bea`
