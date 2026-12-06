# 2026-12-06_203059Z_claude-ui_96a6cd6 — claude-ui tests after isolation labels (DEV-36b)

- **Date (UTC) / duration:** 2026-12-06T20:30:59Z / 12.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 96a6cd625abe9b1b7b140c3dc2d237deca8562d6 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui tests after adding seatbelt and windows-job isolation labels.

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 308, failed 0, skipped 0 (tests); exit code 0; duration 12.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `96a6cd625abe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_203059Z_claude-ui_96a6cd6`
