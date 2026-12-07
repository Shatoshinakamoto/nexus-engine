# 2026-12-07_075221Z_runtime-prefix-flights_e2383b9 — AR-20 prefix flights + counters: runtime_integration suite

- **Date (UTC) / duration:** 2026-12-07T07:52:21Z / 5.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e2383b96b940b74f8870ce8a6edc57cd3ae6d3f8 / not recorded
- **Area / components under test:** runtime-prefix-flights (integration test)
- **Machine:** cloud container

## What was tested and why

Prefix-flight counters and follower wait (AR-20) plus every other runtime_integration test (serving, batching, prefix sharing)

## How it was run

cargo test -p nexus-runtime --test runtime_integration (debug, CARGO_PROFILE_DEV_DEBUG=0)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 65, failed 0, skipped 3 (tests); exit code 0; duration 5.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e2383b96b940` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075221Z_runtime-prefix-flights_e2383b9`
