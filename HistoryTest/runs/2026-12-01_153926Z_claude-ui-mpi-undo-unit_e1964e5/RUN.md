# 2026-12-01_153926Z_claude-ui-mpi-undo-unit_e1964e5 — claude-ui tests and typecheck with Undo added message

- **Date (UTC) / duration:** 2026-12-01T15:39:26Z / 10.1 s
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** e1964e535f79c61f8536301ccebd7db1420c521a / not recorded
- **Area / components under test:** claude-ui-mpi-undo-unit (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui unit tests (incl. tests/chat-undo.test.ts) and the TypeScript check.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 212, failed 0, skipped 0 (tests); exit code 0; duration 10.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e1964e535f79` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_153926Z_claude-ui-mpi-undo-unit_e1964e5`
