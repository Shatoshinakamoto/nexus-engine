# 2026-12-07_213253Z_runtime-jobs-unit_f41765d — RUN-08 job record unit tests (output_id, old records load)

- **Date (UTC) / duration:** 2026-12-07T21:32:53Z / 1.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f41765dacfe0e7ee78744dbedbe1d706e1a7e9c6 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-jobs-unit (unit test)
- **Machine:** cloud container

## What was tested and why

jobs.rs run08 unit tests after image jobs started rendering

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f41765dacfe0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213253Z_runtime-jobs-unit_f41765d`
