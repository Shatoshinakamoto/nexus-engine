# 2026-12-01_041128Z_runtime-ogec_90cd6b9 — OGEC-6 native speech over HTTP: stream contract, gate on text and description, /v1/audio/speech in process, disconnect

- **Date (UTC) / duration:** 2026-12-01T04:11:28Z / 91.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 90cd6b92a22bd836f65a7432ca419dd58b55d857 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (e2e test)
- **Machine:** cloud container

## What was tested and why

Release server with real Parler-TTS tiny and the real text safety classifier, no Piper worker: NDJSON speech stream, refusals before audio, OpenAI-shaped route on the native engine, cancel on disconnect.

## How it was run

python3 -I tests/real/production/live_ogec_speech_stream.py target/release/nexus-runtime (4 vCPU cloud, CPU only)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 91.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `90cd6b92a22b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_041128Z_runtime-ogec_90cd6b9`
