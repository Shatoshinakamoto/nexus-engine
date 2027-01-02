# 2026-12-26_164338Z_claude-ui_938731b — Interface: browser test, all four parts

- **Date (UTC) / duration:** 2026-12-26T16:43:38Z / 50.2 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 938731b0a95905f45bc0bce3e5f1c09f50fe02c7 / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every screen in light and dark with the real CSP and axe-core

## How it was run

ui-smoke, four parts side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 50.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `938731b0a959` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164338Z_claude-ui_938731b`
