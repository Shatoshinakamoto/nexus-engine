# 2026-12-07_063654Z_runtime-ogec_2604da3 — Video loop with the tiny-preview decoder, moving object, 16 frames

- **Date (UTC) / duration:** 2026-12-07T06:36:54Z / 338.9 s
- **Requested by / task or thread:** OGEC tiny-preview decode
- **Commit / branch / PR:** 2604da329804b18297c4b063b68a532067aa6f1e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Speed and trail of the video loop when SD-Turbo decodes with TAESD (compare with 2026-12-07_035330Z, banded decode, same settings)

## How it was run

NEXUS_SD_DECODE=tiny; ogec_video_measure.py --clips action --frames 16 --min-box 256 (box strength 0.2), SD-Turbo 2 steps, keyframe strength 0.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 338.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063654Z_runtime-ogec_2604da3`
