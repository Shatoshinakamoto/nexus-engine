# 2026-12-08_033745Z_deep-grid-harness_fdee1b9 — Fourth mode deep-grid harness self-tests

- **Date (UTC) / duration:** 2026-12-08T03:37:45Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fdee1b908bc219259f6a94b02ab80bc4d54d41f8 / not recorded
- **Area / components under test:** deep-grid-harness (unit test)
- **Machine:** cloud container

## What was tested and why

Shared deep-grid harness: id formula anchors, 20 column checks pass for a good engine, broken engines rejected

## How it was run

cargo test (2 integration + 3 unit tests)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test fourth_mode_deep_grid_harness -- --test-threads=1 && cargo test -p nexus-runtime --lib fourth_mode_deep_grid -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_033745Z_deep-grid-harness_fdee1b9`
