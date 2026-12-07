# 2026-12-07_063404Z_runtime-ogec_2604da3 — Tiny-preview decode: one 512 px SD-Turbo image-to-image frame, banded vs tiny

- **Date (UTC) / duration:** 2026-12-07T06:34:04Z / 167.8 s
- **Requested by / task or thread:** OGEC tiny-preview decode
- **Commit / branch / PR:** 2604da329804b18297c4b063b68a532067aa6f1e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Time per frame and PSNR of the TAESD tiny decoder against the default banded decoder (same seed, prompt, picture)

## How it was run

ogec_video_loop perframe on one 512 px photo crop, 2 steps, strength 0.5, NEXUS_SD_DECODE=banded then tiny; PSNR computed with numpy

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 167.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063404Z_runtime-ogec_2604da3`
