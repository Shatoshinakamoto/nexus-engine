# 2026-12-12_175042Z_runtime-vision_7cfac75 — Ministral 3 3B native: float64 HF text logits (offset 0 and 16384), HF picture span, llama.cpp greedy answer

- **Date (UTC) / duration:** 2026-12-12T17:50:42Z / 29.9 s
- **Requested by / task or thread:** PRC-18b Ministral 3 (thread: Add more native model families)
- **Commit / branch / PR:** 7cfac75698e41ecd48111478495b86edd8485012 / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

PRC-18b: mistral3 text architecture (YaRN attention factor from yarn_log_multiplier, Llama-4 attention temperature), Mistral 3 chat format, Pixtral tower with RMSNorm + 2x2 patch merger, on the real Ministral 3 3B Instruct Q8_0 GGUF + Q8_0 mmproj (direct load).

## How it was run

References in artifacts: ministral3_ref.py (HF Ministral3DecoderLayer float64, streamed per layer, on the GGUF weights; YaRN cos/sin in float64; cases at rotary offset 0 and 16384), ministral3_vision_ref.py (HF PixtralProcessor + PixtralVisionModel + Mistral3MultiModalProjector float64), make_shapes392.py (picture), llama.cpp llama-mtmd-cli answer. Paths are relative to crates/nexus-runtime.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 29.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7cfac75698e4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/llamacpp-reference-ministral3.txt`: other evidence
- `artifacts/make_shapes392.py`: other evidence
- `artifacts/ministral3_ref.py`: other evidence
- `artifacts/ministral3_vision_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_175042Z_runtime-vision_7cfac75`
