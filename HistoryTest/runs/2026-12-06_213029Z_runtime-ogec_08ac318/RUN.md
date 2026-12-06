# 2026-12-06_213029Z_runtime-ogec_08ac318 — OGEC-9b baseline: OGEC-9 loop (outlier check off), moving-object clip

- **Date (UTC) / duration:** 2026-12-06T21:30:29Z / 228.5 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 08ac3188dc12cd374fe1d0ba0d4e9406adeb3cef / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Baseline for OGEC-9b: the OGEC-9 loop (outlier_share 1.0) on the same moving-object clip, with the new trail measure

## How it was run

ogec_video_measure.py, action clip only, 8 frames, 512 px, min box 256, outlier 1.0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 228.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `08ac3188dc12` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_213029Z_runtime-ogec_08ac318`
