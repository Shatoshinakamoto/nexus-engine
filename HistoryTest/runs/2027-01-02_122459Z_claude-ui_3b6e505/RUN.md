# 2027-01-02_122459Z_claude-ui_3b6e505 — VID-1: Research cards show only true states (claude-ui tests)

- **Date (UTC) / duration:** 2027-01-02T12:24:59Z / 28.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3b6e5052ff2f7db1d01c3064328265bde50df240 / claude/vid1-true-cards-2027-01-02
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui tests at the VID-1 commit, including the new card state tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 841, failed 0, skipped 3; exit code 0; duration 28.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b6e5052ff2f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122459Z_claude-ui_3b6e505`
