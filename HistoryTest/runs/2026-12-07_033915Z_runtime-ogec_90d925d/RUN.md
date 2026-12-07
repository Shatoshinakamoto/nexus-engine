# 2026-12-07_033915Z_runtime-ogec_90d925d — OGEC-9b trail idea: 384 px refine boxes, 16 frames

- **Date (UTC) / duration:** 2026-12-07T03:39:15Z / 834.6 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 90d925db6f54f511846987192f06c564e68cf10d / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Do bigger refine boxes (384 px instead of 256) reduce the trail SD-Turbo leaves behind a moving object, and at what cost

## How it was run

ogec_video_measure.py --clips action --frames 16 --min-box 384 (shipped loop defaults), SD-Turbo 2 steps strength 0.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 834.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `90d925db6f54` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_033915Z_runtime-ogec_90d925d`
