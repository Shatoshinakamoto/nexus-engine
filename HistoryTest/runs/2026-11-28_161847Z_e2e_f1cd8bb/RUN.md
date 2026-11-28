# 2026-11-28_161847Z_e2e_f1cd8bb — E2E suite all tiers, release binaries and scipy present

- **Date (UTC) / duration:** 2026-11-28T16:18:47Z / 37.9 s
- **Requested by / task or thread:** native backends thread
- **Commit / branch / PR:** f1cd8bbb3dd9359181d4794d067d3405c1c6f92c (plus uncommitted changes) / claude/project-thread-od4h92
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Opaque-box E2E suite, all tiers, after npm run build, cargo build --release of nexus-ir, nexus-proxy, nexus-ternary-kernels, and scipy installed.

## How it was run

python3 tests/e2e/run_e2e.py --all

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 37.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

npm ci && npm run build && cargo build --release -p nexus-ir -p nexus-proxy -p nexus-ternary-kernels && pip install scipy && python3 tests/e2e/run_e2e.py --all

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_161847Z_e2e_f1cd8bb`
