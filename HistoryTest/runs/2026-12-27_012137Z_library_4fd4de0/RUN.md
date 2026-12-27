# 2026-12-27_012137Z_library_4fd4de0 — Open library on the first joint merge: unit, lint, desktop, docs and static-scan checks (rerun)

- **Date (UTC) / duration:** 2026-12-27T01:21:37Z / 560.0 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 4fd4de0e9823301ec6f2a0dba658759981c5cf92 / 591
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Same checks as the stopped run, with ../nexus-database at its main (0067502).

## How it was run

Scratch script run from a fresh partial clone in the cloud container; debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 951, failed 0, skipped 0 (tests); exit code 124; duration 560.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 124 (stopped at the time limit).

## How to reproduce

Check out commit `4fd4de0e9823` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012137Z_library_4fd4de0`
