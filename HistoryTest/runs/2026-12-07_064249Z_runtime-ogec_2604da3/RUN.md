# 2026-12-07_064249Z_runtime-ogec_2604da3 — image_diffusion_candle + ogec_video unit tests (tiny-preview decode)

- **Date (UTC) / duration:** 2026-12-07T06:42:49Z / 183.4 s
- **Requested by / task or thread:** OGEC tiny-preview decode
- **Commit / branch / PR:** 2604da329804b18297c4b063b68a532067aa6f1e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the SD-Turbo module (incl. the TAESD finder) and the video loop

## How it was run

cargo test --release -p nexus-runtime --lib image_diffusion_candle ogec_video

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 1 (tests); exit code 0; duration 183.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2604da329804` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_064249Z_runtime-ogec_2604da3`
