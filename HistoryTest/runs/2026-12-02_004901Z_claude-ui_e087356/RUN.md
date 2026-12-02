# 2026-12-02_004901Z_claude-ui_e087356 — claude-ui unit tests with Chats served at once (RCR-13 part 2)

- **Date (UTC) / duration:** 2026-12-02T00:49:01Z / 10.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e08735600b40e0de0011af93cd7efb532036c694 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui unit tests incl. the --max-sessions argument helpers.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 225, failed 0, skipped 0 (tests); exit code 0; duration 10.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e08735600b40` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_004901Z_claude-ui_e087356`
