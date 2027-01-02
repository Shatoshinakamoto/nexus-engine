# 2027-01-02_125653Z_claude-ui_602b939 — Interface suite on the joint engine base

- **Date (UTC) / duration:** 2027-01-02T12:56:53Z / 60.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 602b939cdeef9f10d74f89f4a99d64b766a64e3d / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-ui suite with the plan questions, merge-risk card and the repaired model-hub import

## How it was run

npm test

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

963 passed, 2 skipped; the run before the repair had 2 failures (lost import)

passed 963, failed 0, skipped not counted; duration 60.0 s.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125653Z_claude-ui_602b939`
