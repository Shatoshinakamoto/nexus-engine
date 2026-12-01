# 2026-12-01_104409Z_runtime-ogec_aa4ae27 — OGEC-6b native speech over HTTP with Q8 decoder and 20:10:3 plan (rerun of the OGEC-6 live checks)

- **Date (UTC) / duration:** 2026-12-01T10:44:09Z / 45.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aa4ae279034441094a7afeb2393880a44f064993 / not recorded
- **Area / components under test:** runtime-ogec (e2e test)
- **Machine:** cloud container

## What was tested and why

Same 19 live checks as 2026-12-01_041128Z after switching the HTTP engine to Q8_0 decoder layers (f32 output heads) and the 20:10:3 stream plan.

## How it was run

python3 -I tests/real/production/live_ogec_speech_stream.py target/release/nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 45.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aa4ae2790344` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104409Z_runtime-ogec_aa4ae27`
