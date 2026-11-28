# 2026-11-28_172055Z_media-production_c7c1573 — Workspace tests with image-to-image and licence rule

- **Date (UTC) / duration:** 2026-11-28T17:20:55Z / 129.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c7c1573685853f73d1f5373725a6c223f92d0494 (plus uncommitted changes) / not recorded
- **Area / components under test:** media-production (unit test)
- **Machine:** cloud container

## What was tested and why

cargo workspace tests and the fetch_models unit tests after adding image-to-image, the PNG codec and the opt-in licence rule

## How it was run

cargo test --workspace

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 129.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c7c157368585` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_172055Z_media-production_c7c1573`
