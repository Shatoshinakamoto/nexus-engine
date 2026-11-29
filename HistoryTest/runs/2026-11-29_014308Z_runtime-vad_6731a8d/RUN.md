# 2026-11-29_014308Z_runtime-vad_6731a8d — nexus-runtime suite with voice-activity detection, measured on real LibriSpeech speech

- **Date (UTC) / duration:** 2026-11-29T01:43:08Z / 42.6 s
- **Requested by / task or thread:** thread: close remaining cloud-only gaps
- **Commit / branch / PR:** 6731a8d3625a5301f649cd7c432e51c0a34f7576 / claude/project-thread-3bcjl8
- **Area / components under test:** runtime-vad (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite after adding speech_vad.rs and POST /v1/nexus/audio/vad. vad_real_speech.rs measures the detector on 12 real LibriSpeech dev-clean utterances (public hf-internal-testing/librispeech_asr_dummy parquet, sha256 4e69a06fa5edc90921e5e7e39a7084881f8b3ed9c805c574f4f39c6fde27c603, CC-BY-4.0) at three white-noise levels; the VAD lines in the log are the measurements.

## How it was run

Utterances converted to 16 kHz mono WAV with ffmpeg into a scratch folder named by NEXUS_VAD_CORPUS; cargo test -p nexus-runtime -- --nocapture in the Linux cloud container (debug).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 708, failed 0, skipped 6 (tests); exit code 0; duration 42.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6731a8d3625a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_014308Z_runtime-vad_6731a8d`
