# 2027-01-02_121009Z_claude-ui_d59d1f6 — Keyboard walk after waves 625-637

- **Date (UTC) / duration:** 2027-01-02T12:10:09Z / 99.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** d59d1f6bf741979cd059a4cd676620dd90d41fdc / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every screen with the Tab key alone

## How it was run

keyboard-walk.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 99.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d59d1f6bf741` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_121009Z_claude-ui_d59d1f6`
