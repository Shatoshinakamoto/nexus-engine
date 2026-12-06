# 2026-12-06_225301Z_runtime-ogec_6c0d66c — OGEC-9b trail score: swept area vs a painting of the background alone

- **Date (UTC) / duration:** 2026-12-06T22:53:01Z / 4.1 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 6c0d66c06fb5051f73fc746f6cbe776d7f771719 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Scores the last frame of each SD-Turbo output in the area the moving object has left, against SD-Turbo's painting of the background photo alone (same prompt, seed, settings). Higher PSNR and lower far share = less trail

## How it was run

tests/real/runtime/ogec_video_trail.py on the MP4 outputs of runs 2026-12-06_221734Z (OGEC-9 loop), 222403Z (outlier+memory+settle) and 223926Z (plus painted context), 16 frames, 512 px; then the 8-frame set from 211809Z/213029Z/213417Z/215433Z

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6c0d66c06fb5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_225301Z_runtime-ogec_6c0d66c`
