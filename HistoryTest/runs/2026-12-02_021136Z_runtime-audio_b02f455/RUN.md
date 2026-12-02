# 2026-12-02_021136Z_runtime-audio_b02f455 — Voxtral through nexus-runtime serve: input_audio parts on /v1/chat/completions

- **Date (UTC) / duration:** 2026-12-02T02:11:36Z / 200.2 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-8 Voxtral)
- **Commit / branch / PR:** b02f455af90e8843828f5c879a9800436fee8fcb / not recorded
- **Area / components under test:** runtime-audio (e2e test)
- **Machine:** cloud container

## What was tested and why

NRT-8 end to end through the real server binary: an OpenAI input_audio WAV part is decoded by the bounded WAV decoder and heard by the native Voxtral encoder. Transcription, a question about the clip, a no-audio control, and hostile parts (mp3 format, broken base64, audio on a system message) refused.

## How it was run

nexus-runtime serve on loopback with a temporary models folder holding hard links of the Voxtral GGUF and its mmproj (direct GGUF load); greedy decoding; 4 vCPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 200.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b02f455af90e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_021136Z_runtime-audio_b02f455`
