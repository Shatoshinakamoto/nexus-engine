# 2026-12-01_100038Z_runtime-ogec_e0162b9 — OGEC-6b native TTS with Q8_0 decoder weights: speed, SNR vs whole clip, Whisper-tiny WER

- **Date (UTC) / duration:** 2026-12-01T10:00:38Z / 2026.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e0162b918c9609e8027847cea30c09df4e3882ce / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Same command, seed, sentences and plans as the f32 runs 2026-12-01_035954Z / 094709Z, with OGEC_TTS_PRECISION=q8 (decoder linear layers quantised to GGML Q8_0 at load). Output is expected to differ slightly from f32 (different tokens); intelligibility judged by Whisper tiny WER.

## How it was run

OGEC_TTS_PRECISION=q8, release build, 4 vCPU cloud container, CPU only, nothing else running

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2026.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e0162b918c96` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stdout.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/stdout.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100038Z_runtime-ogec_e0162b9`
