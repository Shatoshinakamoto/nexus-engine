# 2026-12-22_061806Z_bench_d0f4410 — NBS-13 judge runner unit tests (nexus-bench + driver)

- **Date (UTC) / duration:** 2026-12-22T06:18:06Z / 10.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0f44105f1d467ab0226e48d6b777bd31bff62ab (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test -p nexus-bench (all, incl. 3 judge tests), clippy -D warnings, fmt check, and the judge driver's Python tests

## How it was run

cargo test/clippy/fmt on nexus-bench; python3 -I -m unittest discover -s scripts/bench

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 10.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d0f44105f1d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_061806Z_bench_d0f4410`
