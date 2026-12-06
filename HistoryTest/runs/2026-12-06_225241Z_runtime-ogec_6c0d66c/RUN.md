# 2026-12-06_225241Z_runtime-ogec_6c0d66c — OGEC-9b model-free proxy matrix (3 clips x 5 loop settings)

- **Date (UTC) / duration:** 2026-12-06T22:52:41Z / 9.8 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 6c0d66c06fb5051f73fc746f6cbe776d7f771719 / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Loop faults measured without a model: the refine step is a fixed idempotent per-pixel style, so every difference from the style of the source is a loop fault (trail, stale patch)

## How it was run

tests/real/runtime/ogec_video_proxy_matrix.sh, 16-frame 512 px clips made with ffmpeg as in ogec_video_measure.py (static, pan, action), min box 256

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 9.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_225241Z_runtime-ogec_6c0d66c`
