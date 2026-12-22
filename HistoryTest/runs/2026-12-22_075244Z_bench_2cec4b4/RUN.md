# 2026-12-22_075244Z_bench_2cec4b4 — NBS-37 clippy: nexus-bench, warnings as errors

- **Date (UTC) / duration:** 2026-12-22T07:52:44Z / 0.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2cec4b4218640da134b97c2448ebefd35e2190a6 / not recorded
- **Area / components under test:** bench (scan test)
- **Machine:** cloud container

## What was tested and why

Lint of the changed crate.

## How it was run

cargo clippy --all-targets -D warnings

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2cec4b421864` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_075244Z_bench_2cec4b4`
