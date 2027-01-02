# 2027-01-02_135738Z_claude-ui_22946be — Browser test, light flows again

- **Date (UTC) / duration:** 2027-01-02T13:57:38Z / 68.8 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 22946becaba60ed1d78abd26fd7e0a5c670753d4 / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

One check failed once in the side-by-side run

## How it was run

ui-smoke.mjs --only flows-light

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 68.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `22946becaba6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_135738Z_claude-ui_22946be`
