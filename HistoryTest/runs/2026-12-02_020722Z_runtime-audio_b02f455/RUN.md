# 2026-12-02_020722Z_runtime-audio_b02f455 — Voxtral Mini 3B listens natively; log-mel and soft tokens vs NumPy reference

- **Date (UTC) / duration:** 2026-12-02T02:07:22Z / 248.1 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-8 Voxtral)
- **Commit / branch / PR:** b02f455af90e8843828f5c879a9800436fee8fcb / not recorded
- **Area / components under test:** runtime-audio (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-8: Voxtral's Whisper-style audio encoder (log-mel front end, two 1-D convolutions, 32 pre-LN blocks) and its 4-frame stacking projector run natively from the llama.cpp GGUF + mmproj, with the Voxtral chat format and the tekken pre-tokenizer. Checks: 375 tokens per 30 s window and length caps; log-mel features and the 375 soft tokens of a speech clip against an independent float64 NumPy implementation of the Hugging Face formulas (artifacts/voxtral_ref.py); a transcription and a question about the clip (greedy); a text-only chat.

## How it was run

ggml-org/Voxtral-Mini-3B-2507-GGUF Q4_K_M + Q8_0 mmproj (pinned, Apache-2.0 per the upstream card). Clip: whisper.cpp samples/jfk.wav (11 s, 16 kHz mono, US public-domain speech), sha256 59dfb9a4acb36fe2a2affc14bacbee2920ff435cb13cc314a08c13f66ba7860e. Reference: PYTHONPATH=<scipy 1.18.1> python3 voxtral_ref.py mmproj.gguf jfk.wav OUT (numpy 2.5.3; scipy only for erf), output log in artifacts.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 248.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b02f455af90e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/voxtral_ref.py`: other evidence
- `artifacts/voxtral_ref_output.log`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_020722Z_runtime-audio_b02f455`
