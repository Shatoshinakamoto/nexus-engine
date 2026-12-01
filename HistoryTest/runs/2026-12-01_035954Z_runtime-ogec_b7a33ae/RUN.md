# 2026-12-01_035954Z_runtime-ogec_b7a33ae — OGEC-6 native streaming TTS (Parler-TTS tiny): first audio, RTF, SNR vs whole clip, Whisper-tiny WER, cancel

- **Date (UTC) / duration:** 2026-12-01T03:59:54Z / 584.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b7a33ae76fe1cc8c41d99d8b9117a104ec54c5f8 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Native Parler-TTS tiny engine (ogec_tts.rs) on 3 benign sentences, seed 42, temperature 1.0: whole clip, three streaming plans (20:40:3, 43:86:3, 86:86:5 DAC frames) and a cancel run; intelligibility by native Whisper tiny WER (speech::score_pair).

## How it was run

release build, 4 vCPU cloud container, CPU only, nothing else running

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 584.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b7a33ae76fe1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stdout.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/stdout.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_035954Z_runtime-ogec_b7a33ae`
