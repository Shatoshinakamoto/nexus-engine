# 2026-12-07_213603Z_runtime-ogec_dc818f6 — OGEC-11 step 1: Mimi speech codec natively on CPU (whole and 80 ms streaming)

- **Date (UTC) / duration:** 2026-12-07T21:36:03Z / 55.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc818f6dcbe9ec394da8eae9d7004c24a439ce0e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Kyutai Mimi (CC-BY-4.0) via candle's mimi module on VITS speech: load, RTF, per-frame latency vs the 80 ms budget, stream vs whole SNR, Whisper tiny WER; 8 and 32 codebooks

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 55.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dc818f6dcbe9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/s0_input.wav`: finished project after the run
- `projects/output/s0_q32_stream.wav`: finished project after the run
- `projects/output/s0_q32_whole.wav`: finished project after the run
- `projects/output/s0_q8_stream.wav`: finished project after the run
- `projects/output/s0_q8_whole.wav`: finished project after the run
- `projects/output/s1_input.wav`: finished project after the run
- `projects/output/s1_q32_stream.wav`: finished project after the run
- `projects/output/s1_q32_whole.wav`: finished project after the run
- `projects/output/s1_q8_stream.wav`: finished project after the run
- `projects/output/s1_q8_whole.wav`: finished project after the run
- `projects/output/s2_input.wav`: finished project after the run
- `projects/output/s2_q32_stream.wav`: finished project after the run
- `projects/output/s2_q32_whole.wav`: finished project after the run
- `projects/output/s2_q8_stream.wav`: finished project after the run
- `projects/output/s2_q8_whole.wav`: finished project after the run
- `projects/output/s3_input.wav`: finished project after the run
- `projects/output/s3_q32_stream.wav`: finished project after the run
- `projects/output/s3_q32_whole.wav`: finished project after the run
- `projects/output/s3_q8_stream.wav`: finished project after the run
- `projects/output/s3_q8_whole.wav`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213603Z_runtime-ogec_dc818f6`
