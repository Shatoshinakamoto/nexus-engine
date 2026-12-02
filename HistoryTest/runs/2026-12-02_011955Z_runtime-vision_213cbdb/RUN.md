# 2026-12-02_011955Z_runtime-vision_213cbdb — Qwen2-VL-2B reads pictures natively (dynamic resolution, M-RoPE); soft tokens and logits vs NumPy reference

- **Date (UTC) / duration:** 2026-12-02T01:19:55Z / 247.2 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5 Qwen2-VL)
- **Commit / branch / PR:** 213cbdba5ee567319c51eeeecc946d77013cbedf (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-5: Qwen2-VL's vision tower (patch conv with the two temporal kernels summed, 2-D rotary attention, QuickGELU MLP, 2x2 patch merger), its ChatML picture markers and multimodal RoPE in the text model run natively from the llama.cpp GGUF and mmproj. Checks grounded answers on two pictures, and for coco.png the 391 soft tokens and the logits after the whole prompt against an independent float64 NumPy implementation of the Hugging Face formulas (artifacts/qwen2vl_ref.py, get_rope_index positions).

## How it was run

ggml-org/Qwen2-VL-2B-Instruct-GGUF Q8_0 + f16 mmproj (pinned). Pictures resized by smart_resize under a 560^2 budget (coco.png 640x480 -> 17x23 merged tokens). Greedy decoding. Reference: python3 -I qwen2vl_ref.py model mmproj coco.png prompt.json ref.json, with prompt.json from NEXUS_QWEN2VL_PROMPT_OUT (artifacts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 247.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `213cbdba5ee5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/q2vl_prompt.json`: other evidence
- `artifacts/qwen2vl_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_011955Z_runtime-vision_213cbdb`
