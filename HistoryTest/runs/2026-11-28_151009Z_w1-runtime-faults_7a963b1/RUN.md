# 2026-11-28_151009Z_w1-runtime-faults_7a963b1 — w1-runtime-faults

- **Date (UTC) / duration:** 2026-11-28T15:10:09Z / 52.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 7a963b1 / not recorded
- **Area / components under test:** w1-runtime-faults (e2e test)
- **Machine:** cloud container

## What was tested and why

Sampler controls, full route sweep, fault injection (corrupt models, SIGKILL, port clash) and graceful-shutdown route on real SmolLM2

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 52.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_MODELS=<dir> python3 -I tests/real/runtime/test_faults_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_151009Z_w1-runtime-faults_7a963b1`
