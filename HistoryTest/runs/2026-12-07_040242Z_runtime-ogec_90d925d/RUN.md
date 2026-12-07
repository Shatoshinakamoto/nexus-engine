# 2026-12-07_040242Z_runtime-ogec_90d925d — OGEC-9b box strength 0.2 on the still and pan clips, 8 frames

- **Date (UTC) / duration:** 2026-12-07T04:02:42Z / 364.8 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 90d925db6f54f511846987192f06c564e68cf10d / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Check that strength 0.2 on refine boxes does not hurt the still and panned clips (compare with 2026-12-06_215433Z at 0.5)

## How it was run

ogec_video_measure.py --clips static,pan --frames 8 --min-box 256 --box-strength 0.2, SD-Turbo 2 steps, keyframe strength 0.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 364.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_040242Z_runtime-ogec_90d925d`
