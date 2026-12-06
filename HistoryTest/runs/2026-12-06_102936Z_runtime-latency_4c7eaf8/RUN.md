# 2026-12-06_102936Z_runtime-latency_4c7eaf8 — Re-run of the tests the latency speed-up affected (mpi_inject_http, cube_undo, mpx_rewind_branch) x5

- **Date (UTC) / duration:** 2026-12-06T10:29:36Z / 10.5 s
- **Requested by / task or thread:** Find latency improvements across source code
- **Commit / branch / PR:** 4c7eaf8b5caad4a82366f9d487f0cf566d2905f3 / not recorded
- **Area / components under test:** runtime-latency (integration test)
- **Machine:** cloud container

## What was tested and why

The three integration test files whose timing assumptions or scheduler races the faster decode exposed, five times each, after LAT-23 pacing and the timing-safe picture test.

## How it was run

for i in 1..5: cargo test --release -p nexus-runtime --test mpi_inject_http --test cube_undo --test mpx_rewind_branch

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 105, failed 0, skipped 5 (tests); exit code 0; duration 10.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4c7eaf8b5caa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_102936Z_runtime-latency_4c7eaf8`
