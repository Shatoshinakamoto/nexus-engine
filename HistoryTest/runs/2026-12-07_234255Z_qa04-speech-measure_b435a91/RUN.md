# 2026-12-07_234255Z_qa04-speech-measure_b435a91 — UNX-QA-04 speech measures: LibriSpeech test-clean (2,620) + 100 LJSpeech lines

- **Date (UTC) / duration:** 2026-12-07T23:42:55Z / 5130.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b435a9169f9c32883bb3c49aec549de3a089aacd (plus uncommitted changes) / not recorded
- **Area / components under test:** qa04-speech-measure (eval test)
- **Machine:** cloud container

## What was tested and why

Whisper-tiny native STT WER/CER over all of test-clean; native VITS TTS RTF/TTFA/round-trip WER on 100 LJSpeech-1.1 lines; reports posted to /v1/nexus/speech/reports. Third attempt: the first was stopped to free the CPU for a build, the second died when the cloud box restarted (no output).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 5130.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `b435a9169f9c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/measure.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_234255Z_qa04-speech-measure_b435a91`
