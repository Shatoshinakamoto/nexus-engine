# 2026-12-07_210522Z_runtime-ogec_dc818f6 — OGEC-14 quick-preview image decode over HTTP (decode: preview|full)

- **Date (UTC) / duration:** 2026-12-07T21:05:22Z / 239.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc818f6dcbe9ec394da8eae9d7004c24a439ce0e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (e2e test)
- **Machine:** cloud container

## What was tested and why

POST /v1/nexus/image/generate decode field: tiny-decoder preview vs full decode, provenance, speed, img2img preview, refusals

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped not counted; exit code 0; duration 239.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dc818f6dcbe9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210522Z_runtime-ogec_dc818f6`
