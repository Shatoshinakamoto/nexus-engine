# 2026-11-30_224037Z_runtime-cube_e76d6c6 — RCR-2 cube scheduler: ring and work-stealing vs serial greedy

- **Date (UTC) / duration:** 2026-11-30T22:40:37Z / 23.7 s
- **Requested by / task or thread:** thread: Plan Rubik's Cube runtime for all models
- **Commit / branch / PR:** e76d6c6e31a90ccdfb17201522d6b8d472ba0904 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

RCR-2 part 1: the pure cube scheduler (mode A ring, mode B work-stealing) passes its unit tests (order, staggering, caps, admission at boundaries, reclamation, yield/resume, determinism), and driving four sessions through a sliced dense/MoE/Mamba/hybrid model with it gives greedy outputs identical to serial runs. RCR-1 tests re-run.

## How it was run

cargo test -p nexus-runtime --lib cube; cargo test -p nexus-runtime --test cube_slices (synthetic fixtures)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 23.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib cube && cargo test -p nexus-runtime --test cube_slices

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_224037Z_runtime-cube_e76d6c6`
