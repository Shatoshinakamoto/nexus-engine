# 2026-12-22_044518Z_bench_1304f41 — NBS-22 nexus-bench fmt, clippy, unit tests + fetcher tests

- **Date (UTC) / duration:** 2026-12-22T04:45:18Z / 10.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1304f4164c98c63a2089aa24ce30a7000fe76264 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings, cargo test -p nexus-bench (4 new vendor tests), Python fetcher URL/redirect tests

## How it was run

cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 54, failed 0, skipped 0 (tests); exit code 0; duration 10.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1304f4164c98` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_044518Z_bench_1304f41`
