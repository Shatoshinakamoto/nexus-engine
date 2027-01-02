# 2027-01-02_131548Z_media-joint2_6108d04 — E2E tier 1 again after adding a file header

- **Date (UTC) / duration:** 2027-01-02T13:15:48Z / 14.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6108d0415e07c7e21fd51745b1353d00451b4995 (plus uncommitted changes) / claude/project-thread-teq3go
- **Area / components under test:** media-joint2 (e2e test)
- **Machine:** cloud container

## What was tested and why

Only the failed tier, after the header line main's raptor_and_adaptive_rag.rs lacked (T1-F20-04)

## How it was run

tests/e2e/run_e2e.py --tier 1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 14.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_131548Z_media-joint2_6108d04`
