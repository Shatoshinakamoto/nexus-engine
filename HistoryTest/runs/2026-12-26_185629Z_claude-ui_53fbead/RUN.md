# 2026-12-26_185629Z_claude-ui_53fbead — Interface tests after merging main

- **Date (UTC) / duration:** 2026-12-26T18:56:29Z / 32.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 53fbead55747f661738b7aa37222c9c2b99e310d / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

All unit tests of the interface

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 883, failed 1, skipped 2 (tests); exit code 1; duration 32.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `53fbead55747` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_185629Z_claude-ui_53fbead`
