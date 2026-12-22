# 2026-12-22_062827Z_bench_98ddcc7 — nexus-bench unit tests + clippy after NBS-23 reader

- **Date (UTC) / duration:** 2026-12-22T06:28:27Z / 6.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 98ddcc7863e2c09bafc11a9419ed27698d283028 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test -p nexus-bench (incl. review.rs cross-language vector), clippy -D warnings, fmt check

## How it was run

cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 65, failed 0, skipped 0 (tests); exit code 0; duration 6.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `98ddcc7863e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_062827Z_bench_98ddcc7`
