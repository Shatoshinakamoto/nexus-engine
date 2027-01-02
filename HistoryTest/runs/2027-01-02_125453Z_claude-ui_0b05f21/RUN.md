# 2027-01-02_125453Z_claude-ui_0b05f21 — Browser test after waves 625-637

- **Date (UTC) / duration:** 2027-01-02T12:54:53Z / 105.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0b05f212882c60a54194ba26d9f259cc4a8fdcbb / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every screen and flow in light and dark, with axe-core

## How it was run

ui-smoke.mjs, four parts side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 4, skipped 0 (packages); exit code 1; duration 105.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `0b05f212882c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125453Z_claude-ui_0b05f21`
