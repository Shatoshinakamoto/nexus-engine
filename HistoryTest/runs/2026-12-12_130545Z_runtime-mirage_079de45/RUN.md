# 2026-12-12_130545Z_runtime-mirage_079de45 — POST /v1/nexus/vision/mirage live check on a loopback runtime server

- **Date (UTC) / duration:** 2026-12-12T13:05:45Z / 4.9 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 079de451f9980d1575ce08335c207b2bf32ab689 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** cloud container

## What was tested and why

The new HTTP route: native answer with polygon masks and OCR, bitmap masks whose runs cover the picture, official engine refused (403) unless NEXUS_MIRAGE_OFFICIAL=1, opt-in 'both' still returns the native answer, refusals for a bad model name, bad threshold, bad mask format, non-image and unknown JSON field.

## How it was run

scripts/research/mirage/route_check.sh: two servers on 127.0.0.1 (default, and NEXUS_MIRAGE_OFFICIAL=1), curl requests built from fixed templates.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

MODELS_DIR=<dir with mirage/> PICTURE=synth1.png scripts/research/mirage/route_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130545Z_runtime-mirage_079de45`
