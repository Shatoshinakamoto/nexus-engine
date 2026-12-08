# 2026-12-08_032043Z_runtime-audio-formats_8e2dc83 — UNX-RUN-06/API-07 non-WAV speech uploads

- **Date (UTC) / duration:** 2026-12-08T03:20:43Z / 334.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8e2dc83401b8592ba287c9661e0c0d6694ee1a97 / not recorded
- **Area / components under test:** runtime-audio-formats (integration test)
- **Machine:** cloud container

## What was tested and why

40 LibriSpeech test-clean clips as WAV, native FLAC, MP3 64k, Ogg Vorbis q4 and M4A AAC 64k through /v1/audio/transcriptions (native Whisper tiny), WER per format; raw audio/flac body; WebM/Opus named refusal; 11-minute FLAC silence bomb refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 334.4 s.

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
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_032043Z_runtime-audio-formats_8e2dc83`
