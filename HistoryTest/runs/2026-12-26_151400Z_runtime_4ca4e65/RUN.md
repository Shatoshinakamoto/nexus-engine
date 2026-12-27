# 2026-12-26_151400Z_runtime_4ca4e65 — nexus-runtime integration tests, debug build

- **Date (UTC) / duration:** 2026-12-26T15:14:00Z / not recorded
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 4ca4e65489bc142ff481b0dd064d5f90eccb6d49 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Every test file of nexus-runtime after the tool share connector change.

## How it was run

cargo test -p nexus-runtime, 12 files at a time.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1905, failed 5, skipped 111.

## Failures and analysis

The five failed tests need downloaded models (NEXUS_REAL_MODELS). CI skips them by name in this step and runs them in a release step of their own; that step was not run here.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `4ca4e65489bc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rtall.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151400Z_runtime_4ca4e65`
