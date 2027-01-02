# 2027-01-02_134736Z_claude-ui_6897a1a — Interface tests after waves 625-637

- **Date (UTC) / duration:** 2027-01-02T13:47:36Z / 39.7 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 6897a1a64ccc02482ac8eca6cd6ee750b18c2346 / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

All unit tests of the interface

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1039, failed 0, skipped 2 (tests); exit code 0; duration 39.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6897a1a64ccc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_134736Z_claude-ui_6897a1a`
