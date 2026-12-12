# 2026-12-12_161227Z_runtime-audio_437b3ed — PRC-21 Qwen2-Audio 7B native audio vs float64 Hugging Face reference + real chat

- **Date (UTC) / duration:** 2026-12-12T16:12:27Z / 94.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 437b3ed16f780fcdb210786d2ee247da493b2b99 / not recorded
- **Area / components under test:** runtime-audio (integration test)
- **Machine:** cloud container

## What was tested and why

Native Qwen2-Audio (qwen2a projector): prompt ids vs Qwen2AudioProcessor, soft tokens vs float64 Qwen2AudioEncoder+projector on the same mmproj weights with the padding mask, log-mel vs WhisperFeatureExtractor, greedy answer on the JFK clip.

## How it was run

Real mradermacher/Qwen2-Audio-7B-Instruct-GGUF Q4_K_M + mmproj-f16 (fetch id qwen2-audio-7b-gguf) converted with --policy q8_0; reference written by qwen2a_ref.py (transformers 5.27.1, torch CPU, float64); clip = whisper.cpp samples/jfk.wav (sha256 59dfb9a4...).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 94.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `437b3ed16f78` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/q2a-probe-nomask.log`: other evidence
- `artifacts/qwen2a_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_161227Z_runtime-audio_437b3ed`
