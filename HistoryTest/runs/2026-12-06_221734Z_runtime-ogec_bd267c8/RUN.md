# 2026-12-06_221734Z_runtime-ogec_bd267c8 — OGEC-9b baseline: OGEC-9 loop, moving object, 16 frames

- **Date (UTC) / duration:** 2026-12-06T22:17:34Z / 388.9 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** bd267c85c89b05ac391dd84aa89f14fd26c9d302 / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Baseline: OGEC-9 loop (outlier check, memory and settle pass off) on the 16-frame moving-object clip

## How it was run

ogec_video_measure.py --clips action --frames 16 --outlier 1 --memory 0 --settle 0, 512 px, min box 256, SD-Turbo 2 steps strength 0.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 388.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bd267c85c89b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_221734Z_runtime-ogec_bd267c8`
