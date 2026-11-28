# 2026-11-28_162011Z_e2e_f1cd8bb — E2E suite all tiers after fixes

- **Date (UTC) / duration:** 2026-11-28T16:20:11Z / 38.1 s
- **Requested by / task or thread:** native backends thread
- **Commit / branch / PR:** f1cd8bbb3dd9359181d4794d067d3405c1c6f92c (plus uncommitted changes) / claude/project-thread-od4h92
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Opaque-box E2E suite, all tiers, after fixing the two source headers and the Windows-path literal, with safetensors and scipy installed.

## How it was run

python3 tests/e2e/run_e2e.py --all

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 38.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm ci && npm run build && cargo build --release -p nexus-ir -p nexus-proxy -p nexus-ternary-kernels && pip install scipy safetensors numpy && python3 tests/e2e/run_e2e.py --all

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_162011Z_e2e_f1cd8bb`
