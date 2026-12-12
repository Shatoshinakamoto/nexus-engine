# 2026-12-12_190223Z_runtime-diffusion_8113d61 — PRC-20 fetch_models lock tests after the licence-note fix

- **Date (UTC) / duration:** 2026-12-12T19:02:23Z / 0.1 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 8113d61b1be6543c51ee7e91c663406b5b41121c / main
- **Area / components under test:** runtime-diffusion (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/real downloader test suite after adding sdxl-base and fixing the missing Gemma licence notes (re-run of 185934Z).

## How it was run

python3 -I tests/real/runtime/test_fetch_models.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_fetch_models.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_190223Z_runtime-diffusion_8113d61`
