# 2026-12-06_215433Z_runtime-ogec_9c3bf8a — OGEC-9b loop with outlier check + settle pass + background memory, 3 clips at 512 px

- **Date (UTC) / duration:** 2026-12-06T21:54:33Z / 567.0 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 9c3bf8aadd32d7d304d11f68a4cd8497e326c230 / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

OGEC-9b: full loop (outlier 0.01, settle radius 2, memory on) on still, pan and moving-object clips with SD-Turbo, plus the model-free proxy

## How it was run

ogec_video_measure.py, 8 frames, 512 px, min box 256, SD-Turbo 2 steps strength 0.5, 4 vCPU

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 567.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9c3bf8aadd32` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_215433Z_runtime-ogec_9c3bf8a`
