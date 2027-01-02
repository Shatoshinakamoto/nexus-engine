# 2027-01-02_125639Z_claude-ui_0b05f21 — Keyboard walk after waves 625-637

- **Date (UTC) / duration:** 2027-01-02T12:56:39Z / 112.5 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0b05f212882c60a54194ba26d9f259cc4a8fdcbb / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every screen with the Tab key alone

## How it was run

keyboard-walk.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 112.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125639Z_claude-ui_0b05f21`
