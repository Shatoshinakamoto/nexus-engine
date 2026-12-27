# 2026-12-27_011956Z_library_2016117 — Open library on the first joint merge: unit, lint, desktop, docs and static-scan checks

- **Date (UTC) / duration:** 2026-12-27T01:19:56Z / 21.2 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 20161171f98cf0a3c6244a3ba5805cd1949549aa / 591
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

The open library work merged onto 905be3f345db for the second joint engine merge: rustfmt, nexus-library/nexus-sitelearn/nexus-runtime tests, clippy -D warnings, claude-ui typecheck and tests, claude-rust-core parity, coverage audit, docs tests, E2E suite validation, F-20 static scans, conflict markers.

## How it was run

Scratch script run from a fresh partial clone in the cloud container; debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 21.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `20161171f98c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_011956Z_library_2016117`
