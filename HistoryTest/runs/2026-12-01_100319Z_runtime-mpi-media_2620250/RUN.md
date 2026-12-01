# 2026-12-01_100319Z_runtime-mpi-media_2620250 — Media edits on real SD-Turbo, MusicGen small and Parler-TTS tiny

- **Date (UTC) / duration:** 2026-12-01T10:03:19Z / 559.0 s
- **Requested by / task or thread:** MPI-7/MPI-8/MPI-9
- **Commit / branch / PR:** 2620250c4f8220968eb784ffaaad773f24826693 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-media (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-7: SD-Turbo prompt switch before step 0 equals the new prompt's picture; a switch at step 2 of 4 differs from both prompts' pictures. MPI-8: MusicGen small, same seed, prompt switch at frame 150 of 300: the 5 chunks sent before the switch are identical, 7 later chunks change. MPI-9: Parler-TTS tiny over HTTP: an append edit after the first chunk is spoken in the same stream (182784 -> 291840 samples at 44.1 kHz), one continuous clip clock, edit listed on the done line, id 404 after the stream. Plus the route refusal test without weights.

## How it was run

NEXUS_REAL_MEDIA_DIR=<models dir> NEXUS_REAL_MEDIA_OUT=<out dir> cargo test --release -p nexus-runtime --test mpi_media_real -- --nocapture --test-threads 1. Models from scripts/real/fetch_models.py (sd-turbo and musicgen-small with --accept-licence for testing; weights not stored). CPU, 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped not counted; duration 559.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch --dest <dir> --accept-licence musicgen-small --accept-licence sd-turbo --allow-large parler-tts-tiny musicgen-small sd-turbo; then the command

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sd_first.png`: other evidence
- `artifacts/sd_second.png`: other evidence
- `artifacts/sd_switch_at_2.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/media_real.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100319Z_runtime-mpi-media_2620250`
