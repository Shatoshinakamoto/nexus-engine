# 2026-12-22_051918Z_bench_cd06a1e — NBS-12 value view: fmt, clippy, unit tests

- **Date (UTC) / duration:** 2026-12-22T05:19:18Z / 7.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** cd06a1eba07bfe5ae0cc3b24ebbd83694f3f5bd3 / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings, cargo test -p nexus-bench (value view asserts in markdown usage test)

## How it was run

cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 57, failed 0, skipped 0 (tests); exit code 0; duration 7.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cd06a1eba07b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_051918Z_bench_cd06a1e`
