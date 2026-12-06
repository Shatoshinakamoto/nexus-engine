# 2026-12-06_210108Z_runtime-ogec_5ffccd8 — OGEC-6c over HTTP: VITS speech routes (16 checks), Parler routes unchanged (19 checks), OGEC + speech unit tests

- **Date (UTC) / duration:** 2026-12-06T21:01:08Z / not recorded
- **Requested by / task or thread:** OGEC-6c native fast voice
- **Commit / branch / PR:** 5ffccd84 / not recorded
- **Area / components under test:** runtime-ogec (e2e test)
- **Machine:** cloud container

## What was tested and why

The speech routes after OGEC-6c: POST /v1/nexus/speech/generate/stream and POST /v1/audio/speech choose VITS by default and Parler for voice descriptions; new engine and speed fields; MPI-9 append edits, max_seconds cut, cancel on disconnect, provenance and signature on the stored WAV, child-safety refusal before any audio. Also re-runs the existing Parler live harness (only Parler installed) to show no regression, and the unit tests whose names contain ogec_ or speech (engine choice rules, spline, noise, plans, G2P, config check).

## How it was run

Release build of nexus-runtime at 5ffccd84 on loopback. NEXUS_REAL_MODELS=<models> python3 -I tests/real/production/live_ogec_vits_speech.py target/release/nexus-runtime (vits-ljs + cmudict, parler-tts-tiny, distilbert-nsfw-text symlinked into a temp models dir; port 18766). Then python3 -I tests/real/production/live_ogec_speech_stream.py target/release/nexus-runtime (Parler only, port 18764). cargo test --release -p nexus-runtime --lib -- ogec_ speech.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

live_ogec_vits_speech: 16/16 checks passed (start line vits-ljs at 22050 Hz, 4 chunks on one clip clock, first chunk 1.05 s including the model load on the first request, stored output signed and verified, description routed to Parler, four named 400 refusals, temperature 0 repeatable, speed 1.5 gives 1.73 s vs 2.38 s, child-safety 403, max_seconds 2.0 gives exactly 44100 samples, append edit adds 2.9 s in the same stream, /v1/audio/speech WAV at 22050 Hz and speed 1.25 accepted, next request after a disconnect starts its first chunk in 0.93 s, the cancelled sentence stored nothing). live_ogec_speech_stream (Parler): 19/19 passed. Unit tests: 83 passed, 0 failed.

passed 118, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All checks passed.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch vits-ljs parler-tts-tiny distilbert-nsfw-text; cargo build --release -p nexus-runtime --bin nexus-runtime; run the two harnesses with NEXUS_REAL_MODELS set to the fetch destination.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/lib_tests.log`: log of the run
- `logs/logs/live_parler.stderr.log`: log of the run
- `logs/logs/live_vits.stderr.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/live_parler.jsonl`: result file
- `results/results/live_vits.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_210108Z_runtime-ogec_5ffccd8`
