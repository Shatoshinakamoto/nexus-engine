# 2026-11-30_223505Z_runtime-cube_088ac04 — RCR-1 regression: nexus-runtime lib unit tests after forward refactor

- **Date (UTC) / duration:** 2026-11-30T22:35:05Z / 28.3 s
- **Requested by / task or thread:** thread: Plan Rubik's Cube runtime for all models
- **Commit / branch / PR:** 088ac040d560582cfb7b9a025ec5887b1865cc40 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

The forward_token / forward_batch split into embedding + layer range + head (RCR-1) must not change any existing nexus-runtime unit test.

## How it was run

cargo test -p nexus-runtime --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 730, failed 0, skipped 3 (tests); exit code 0; duration 28.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_223505Z_runtime-cube_088ac04`
