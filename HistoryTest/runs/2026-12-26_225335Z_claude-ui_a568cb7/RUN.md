# 2026-12-26_225335Z_claude-ui_a568cb7 — Browser test, four parts

- **Date (UTC) / duration:** 2026-12-26T22:53:35Z / 70.7 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** a568cb7872477ec999ed75a93937607d1d9afdcc / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every screen and flow in light and dark, with axe-core

## How it was run

ui-smoke.mjs, four parts side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 70.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a568cb787247` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225335Z_claude-ui_a568cb7`
