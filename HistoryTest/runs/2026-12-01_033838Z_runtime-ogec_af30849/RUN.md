# 2026-12-01_033838Z_runtime-ogec_af30849 — OGEC-3 streamed text-to-music over HTTP: chunk contract, gate, provenance, disconnect, real MusicGen

- **Date (UTC) / duration:** 2026-12-01T03:38:38Z / 80.0 s
- **Requested by / task or thread:** OGEC-3
- **Commit / branch / PR:** af3084929c6da74f8abc4d0bf2d233ca80590eca / not recorded
- **Area / components under test:** runtime-ogec (e2e test)
- **Machine:** cloud container

## What was tested and why

POST /v1/nexus/audio/generate/stream end to end with the real musicgen-small weights and the real text safety classifier: NDJSON contract with clip-clock timestamps, first chunk before the end, joined PCM vs the whole-clip route, signed stored output, gate and parameter refusals before any audio, same auth posture as the whole-clip route, and disconnect freeing the engine with nothing stored.

## How it was run

Release nexus-runtime served on loopback 18763 with a temp models folder (musicgen-small symlinked, distilbert-nsfw-text copied), 3 s clip seed 7, then a 20 s clip abandoned after its first chunk and a 2 s clip right after. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 80.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release -p nexus-runtime; NEXUS_REAL_MODELS=<dir with musicgen-small and distilbert-nsfw-text> python3 -I tests/real/production/live_ogec_audio_stream.py target/release/nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_033838Z_runtime-ogec_af30849`
