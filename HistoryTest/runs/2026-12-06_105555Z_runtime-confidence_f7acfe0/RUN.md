# 2026-12-06_105555Z_runtime-confidence_f7acfe0 — nexus-runtime + nexus-weightpack test suites after confidence and delta mode

- **Date (UTC) / duration:** 2026-12-06T10:55:55Z / 334.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f7acfe0f9345d1e45d353e93a4c0c797ac6c3bcf / not recorded
- **Area / components under test:** runtime-confidence (unit test)
- **Machine:** cloud container

## What was tested and why

All tests (no-fail-fast)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1278, failed 2, skipped 8 (tests); exit code 101; duration 334.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `f7acfe0f9345` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_105555Z_runtime-confidence_f7acfe0`
