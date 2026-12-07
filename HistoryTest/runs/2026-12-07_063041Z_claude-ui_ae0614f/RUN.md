# 2026-12-07_063041Z_claude-ui_ae0614f — claude-ui tests after QAH-9/10/12 (findings, schedule, Work hub)

- **Date (UTC) / duration:** 2026-12-07T06:30:41Z / 12.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ae0614fa71e4d2b7a6fa3c3699123f42fb9fb974 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui tests incl. findings preview test and every-method bridge test.

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 326, failed 0, skipped 0 (tests); exit code 0; duration 12.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063041Z_claude-ui_ae0614f`
