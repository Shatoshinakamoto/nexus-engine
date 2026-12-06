# 2026-12-06_204250Z_claude-ui-develop-preview_1288574 — Develop dictation click-through (DEV-29), Chromium fake microphone

- **Date (UTC) / duration:** 2026-12-06T20:42:50Z / 7.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1288574aa2c7df5de1ab58c5152a363208b63c9c (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Vite preview of claude-ui (mock bridge): Dictate button, recording state, live mic track, transcript added to the box not sent, tracks ended

## How it was run

Chromium with --use-fake-device-for-media-stream; script archived in artifacts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1288574aa2c7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run3/01-recording.png`: result file
- `results/run3/02-transcribed.png`: result file
- `results/run3/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_204250Z_claude-ui-develop-preview_1288574`
