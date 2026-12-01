# 2026-12-01_034050Z_runtime_b37e691 — nexus-runtime full test suite on the OGEC-3 branch

- **Date (UTC) / duration:** 2026-12-01T03:40:50Z / 150.8 s
- **Requested by / task or thread:** OGEC-3 PR
- **Commit / branch / PR:** b37e691d2c7efd187b37267782289a4a0bf49e59 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime lib, integration and example-build tests after adding the audio stream route.

## How it was run

cargo test --release -p nexus-runtime --all-targets (real-model tests skip without their model env vars).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 976, failed 0, skipped 6 (tests); exit code 0; duration 150.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --all-targets

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_034050Z_runtime_b37e691`
