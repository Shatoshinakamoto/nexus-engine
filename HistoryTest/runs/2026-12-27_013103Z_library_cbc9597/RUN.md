# 2026-12-27_013103Z_library_cbc9597 — Open library on the first joint merge: unit, lint, desktop, docs and static-scan checks (third run)

- **Date (UTC) / duration:** 2026-12-27T01:31:03Z / 422.3 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** cbc9597b31675f21484793ca3b51d5d7a5fd9329 / 591
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Same checks as the two stopped runs, with ../nexus-database at its main and a longer time limit.

## How it was run

Scratch script run from a fresh partial clone in the cloud container; debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 951, failed 0, skipped 0 (tests); exit code 0; duration 422.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cbc9597b3167` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_013103Z_library_cbc9597`
