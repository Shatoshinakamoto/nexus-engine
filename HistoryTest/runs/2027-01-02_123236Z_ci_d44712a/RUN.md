# 2027-01-02_123236Z_ci_d44712a — Sheprd batch on the second joint merge with main: workflow replay

- **Date (UTC) / duration:** 2027-01-02T12:32:36Z / 1876.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d44712af10fcc75551bcc47b1a6be87368064841 / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 356, failed 1, skipped 5 (tests); exit code 1; duration 1876.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `d44712af10fc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay2.sh`: other evidence
- `artifacts/replay3.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_123236Z_ci_d44712a`
