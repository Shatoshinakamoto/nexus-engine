# 2026-12-22_052223Z_bench_a929eff — NBS-26 export: fmt, clippy, unit tests

- **Date (UTC) / duration:** 2026-12-22T05:22:23Z / 8.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a929eff3bbf3d4fa8fb4b238a12257a495cc8a5c / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings, cargo test -p nexus-bench (export round trip + hostile values)

## How it was run

cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 58, failed 0, skipped 0 (tests); exit code 0; duration 8.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a929eff3bbf3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_052223Z_bench_a929eff`
