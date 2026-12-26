# 2026-12-26_225301Z_claude-ui_a568cb7 — Interface tests

- **Date (UTC) / duration:** 2026-12-26T22:53:01Z / 33.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** a568cb7872477ec999ed75a93937607d1d9afdcc / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

All unit tests of the interface, with the roles of a shared computer

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 911, failed 2, skipped 2 (tests); exit code 1; duration 33.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225301Z_claude-ui_a568cb7`
