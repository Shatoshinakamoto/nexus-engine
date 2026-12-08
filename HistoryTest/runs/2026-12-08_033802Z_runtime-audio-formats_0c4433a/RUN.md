# 2026-12-08_033802Z_runtime-audio-formats_0c4433a — UNX-RUN-06/API-07 non-WAV uploads and streaming transcription

- **Date (UTC) / duration:** 2026-12-08T03:38:02Z / 356.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0c4433af51ff4fd015b89f30a4efb769dcbb6eea / not recorded
- **Area / components under test:** runtime-audio-formats (integration test)
- **Machine:** cloud container

## What was tested and why

40 LibriSpeech clips in WAV/FLAC/MP3/Ogg/M4A, raw FLAC body, WebM/Opus named refusal, FLAC silence bomb, and stream=true over about 75 s of joined clips (deltas before done, same text as plain), stream+srt refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 356.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0c4433af51ff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_033802Z_runtime-audio-formats_0c4433a`
