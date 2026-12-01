# 2026-12-01_103738Z_runtime-ogec_6496fdb — OGEC-6b native TTS, Q8_0 decoder layers with f32 output heads: speed, SNR, Whisper-tiny WER, smaller decode context

- **Date (UTC) / duration:** 2026-12-01T10:37:38Z / 228.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6496fdb4928249414da08d0dec1d993922de85d7 / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Same seed and sentences as the f32 runs; OGEC_TTS_PRECISION=q8 with the 9 output heads kept f32 (after run 100038Z broke end-of-speech). Plans 20:10:3, 43:20:3, 43:86:3 to measure how much the codec's left context costs now that the decoder step is faster.

## How it was run

OGEC_TTS_PRECISION=q8, release build, 4 vCPU cloud container, CPU only, nothing else running

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 228.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6496fdb49282` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stdout.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/stdout.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103738Z_runtime-ogec_6496fdb`
