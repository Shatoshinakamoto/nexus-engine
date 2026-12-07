# 2026-12-07_040226Z_runtime-ogec_90d925d — OGEC-9b trail score: box strength 0.5 / 0.3 / 0.2 and 384 px boxes

- **Date (UTC) / duration:** 2026-12-07T04:02:26Z / 2.9 s
- **Requested by / task or thread:** OGEC-9b video loop trail
- **Commit / branch / PR:** 90d925db6f54f511846987192f06c564e68cf10d / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Trail score (swept area vs SD-Turbo painting of the background alone) for the two model-side ideas

## How it was run

tests/real/runtime/ogec_video_trail.py on the MP4 outputs of runs 2026-12-06_222403Z (shipped, strength 0.5), 2026-12-07_032808Z (box strength 0.3), the box strength 0.2 run and 2026-12-07_033915Z (384 px boxes); 16 frames, 512 px

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_040226Z_runtime-ogec_90d925d`
