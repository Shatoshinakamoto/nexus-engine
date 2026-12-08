# 2026-12-08_032656Z_runtime-audio-decode-unit_8e2dc83 — UNX-RUN-06/API-07 audio decode unit + route integration tests

- **Date (UTC) / duration:** 2026-12-08T03:26:56Z / 392.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8e2dc83401b8592ba287c9661e0c0d6694ee1a97 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-audio-decode-unit (unit test)
- **Machine:** cloud container

## What was tested and why

audio_decode unit tests (refusals, WAV header) and the audio route integration test (OpenAI shapes, honest refusals with no backend installed); also re-runs json_constraint unit tests

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 392.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8e2dc83401b8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_032656Z_runtime-audio-decode-unit_8e2dc83`
