# 2026-12-06_204815Z_runtime_c2d67a3 — nexus-runtime + nexus-ternary-kernels suites with the transposed hsum exact kernels

- **Date (UTC) / duration:** 2026-12-06T20:48:15Z / 419.3 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5, RTM-6)
- **Commit / branch / PR:** c2d67a3d592ef04cf24747df37363f69fed966cf / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check after the transposed 8-way hsum change in fast_kernels.rs (default on).

## How it was run

cargo test --release -p nexus-ternary-kernels -p nexus-runtime --no-fail-fast on the 4 vCPU cloud VM

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1328, failed 2, skipped 9 (tests); exit code 101; duration 419.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --release -p nexus-ternary-kernels -p nexus-runtime --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_204815Z_runtime_c2d67a3`
