# 2026-12-06_223926Z_runtime-ogec_12c8ddf — OGEC-9b loop with painted context, moving object, 16 frames

- **Date (UTC) / duration:** 2026-12-06T22:39:26Z / 478.0 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 12c8ddfa8f842de84cb9006d78e290de7ee51847 / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

OGEC-9b: refine boxes cut from the current painting (source only in refined patches), plus outlier check, memory and settle pass, on the 16-frame moving-object clip

## How it was run

ogec_video_measure.py --clips action --frames 16 (defaults: outlier 0.01, memory 1, settle 2, painted 1), 512 px, min box 256, SD-Turbo 2 steps strength 0.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 478.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `12c8ddfa8f84` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_223926Z_runtime-ogec_12c8ddf`
