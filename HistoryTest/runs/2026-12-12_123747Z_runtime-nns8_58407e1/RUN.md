# 2026-12-12_123747Z_runtime-nns8_58407e1 — NNS-8 realtime socket mux wiring

- **Date (UTC) / duration:** 2026-12-12T12:37:47Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 58407e1b4439d5d93eb3bda0d306d6cb0b71f253 / not recorded
- **Area / components under test:** runtime-nns8 (unit test)
- **Machine:** cloud container

## What was tested and why

realtime_thalamus + realtime_ws unit tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib realtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123747Z_runtime-nns8_58407e1`
