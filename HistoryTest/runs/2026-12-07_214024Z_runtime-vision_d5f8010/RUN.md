# 2026-12-07_214024Z_runtime-vision_d5f8010 — runtime-vision

- **Date (UTC) / duration:** 2026-12-07T21:40:24Z / 583.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d5f8010fe46ff373ec8bab5a0bf513b49c349f0c / not recorded
- **Area / components under test:** runtime-vision (e2e test)
- **Machine:** cloud container

## What was tested and why

NRT-1 JPEG: Gemma 3 4B (.nexus with projector) through the real nexus-runtime serve binary; the original six picture checks plus a full camera-size JPEG (bee-camera.jpg, 5184x3456, re-saved from bee.jpg at quality 75) via data:image/jpeg URL and Ollama images

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 583.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d5f8010fe46f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214024Z_runtime-vision_d5f8010`
