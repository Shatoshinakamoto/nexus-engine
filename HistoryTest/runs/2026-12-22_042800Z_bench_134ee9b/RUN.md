# 2026-12-22_042800Z_bench_134ee9b — NBS-14 nexus-bench unit tests, fmt, clippy, adapter tests

- **Date (UTC) / duration:** 2026-12-22T04:28:00Z / 9.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 134ee9b9a1b37643ed0bafdd3d7cac292a8ac77e / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings, cargo test -p nexus-bench (incl. 5 irt tests), python adapter tests (incl. Quick selection)

## How it was run

cargo + unittest

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 45, failed 0, skipped 0 (tests); exit code 0; duration 9.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `134ee9b9a1b3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042800Z_bench_134ee9b`
