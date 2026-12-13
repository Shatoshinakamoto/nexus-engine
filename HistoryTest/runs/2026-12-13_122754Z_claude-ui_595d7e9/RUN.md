# 2026-12-13_122754Z_claude-ui_595d7e9 — claude-ui unit tests incl. Estimate memory text from the real fit answer

- **Date (UTC) / duration:** 2026-12-13T12:27:54Z / 17.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 595d7e96 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

all claude-ui unit tests; model-hub.test.ts 'Estimate memory reads the runtime's real fit answer'

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 595, failed 0, skipped 2 (tests); exit code 0; duration 17.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `595d7e96` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_122754Z_claude-ui_595d7e9`
