# 2026-11-28_162114Z_native-backends_f1cd8bb — Connector training backend tests

- **Date (UTC) / duration:** 2026-11-28T16:21:14Z / 176.4 s
- **Requested by / task or thread:** native backends thread
- **Commit / branch / PR:** f1cd8bbb3dd9359181d4794d067d3405c1c6f92c (plus uncommitted changes) / claude/project-thread-od4h92
- **Area / components under test:** native-backends (integration test)
- **Machine:** cloud container

## What was tested and why

Real connector (projector and adapter) trainer: unit tests and HTTP tests on the connector route, gate on unrelated targets, hostile inputs, determinism.

## How it was run

cargo test -p nexus-runtime --release --lib connector_native, then the native_backends connector tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 176.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --release --lib connector_native && cargo test -p nexus-runtime --release --test native_backends connector -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_162114Z_native-backends_f1cd8bb`
