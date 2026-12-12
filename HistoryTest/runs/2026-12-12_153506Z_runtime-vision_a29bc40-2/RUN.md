# 2026-12-12_153506Z_runtime-vision_a29bc40-2 — PRC-18: Qwen2.5-VL 7B native vision tower vs float64 Hugging Face, plus grounded answers

- **Date (UTC) / duration:** 2026-12-12T15:35:06Z / 140.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a29bc401 / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

Projector qwen2.5vl_merger: window attention (pattern 8), RMSNorm, SwiGLU; soft tokens vs transformers Qwen2_5_VisionTransformerPretrainedModel in float64 with the mmproj weights on a 364x252 picture (13x9 grid, partial windows); two greedy questions.

## How it was run

cargo test --release -p nexus-runtime --test vision_qwen25vl_real -- --nocapture; model ggml-org/Qwen2.5-VL-7B-Instruct-GGUF (Q4_K_M + mmproj f16, Apache-2.0) compiled --policy q8_0. Reference qwen25vl_ref.py (artifact). Probe: with the window mask switched off the soft tokens differ by 10.3, so the test detects it. Run on the working tree that became commit a29bc401.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed (140 s). Soft tokens 9x13: max |diff| 9.6e-4 on values up to 12.58. Answers: 'A red circle. A blue square. A green triangle.'; squares 'Red, Green, Blue, Yellow, Black, Orange'.

passed 1, failed 0, skipped not counted; duration 140.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a29bc401` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/qwen25vl_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/q25.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153506Z_runtime-vision_a29bc40-2`
