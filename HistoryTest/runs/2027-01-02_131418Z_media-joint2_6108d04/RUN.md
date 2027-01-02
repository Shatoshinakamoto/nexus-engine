# 2027-01-02_131418Z_media-joint2_6108d04 — E2E tiers and UI tests on the second joint base

- **Date (UTC) / duration:** 2027-01-02T13:14:18Z / 80.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6108d0415e07c7e21fd51745b1353d00451b4995 / claude/project-thread-teq3go
- **Area / components under test:** media-joint2 (e2e test)
- **Machine:** cloud container

## What was tested and why

Release programs built from the merged branch; UI tests and the four E2E tiers

## How it was run

npm run build; npm test; tests/e2e/run_e2e.py --tier 1..4

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 1; duration 80.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `6108d0415e07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_131418Z_media-joint2_6108d04`
