# 2026-12-07_072234Z_runtime_3c8c7fb — nexus-runtime library tests after adaptive draft length

- **Date (UTC) / duration:** 2026-12-07T07:22:34Z / 184.1 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-6)
- **Commit / branch / PR:** 3c8c7fb2984cfbea4b8b118afaf4f3699ab7dd49 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of the GenSession change (opt-in draft tuner) and the new spec_adaptive tests.

## How it was run

cargo test --release -p nexus-runtime --lib on the 4 vCPU cloud VM

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 956, failed 0, skipped 4 (tests); exit code 0; duration 184.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_072234Z_runtime_3c8c7fb`
