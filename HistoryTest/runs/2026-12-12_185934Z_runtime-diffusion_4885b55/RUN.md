# 2026-12-12_185934Z_runtime-diffusion_4885b55 — PRC-20 fetch_models lock tests after adding sdxl-base

- **Date (UTC) / duration:** 2026-12-12T18:59:34Z / 0.1 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 4885b550397c8fa44b6e1a3dc6dce77d89b885cd (plus uncommitted changes) / main
- **Area / components under test:** runtime-diffusion (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/real test suite for the pinned downloader after the sdxl-base lock entry (licence gate, large flag, pins).

## How it was run

python3 -I tests/real/runtime/test_fetch_models.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 1, skipped 0 (tests); exit code 1; duration 0.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I tests/real/runtime/test_fetch_models.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_185934Z_runtime-diffusion_4885b55`
