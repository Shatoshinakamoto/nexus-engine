# 2026-12-12_163419Z_runtime-vision_c592568 — PRC-18 Qwen3-VL 2B native vision vs Hugging Face (float64 tower, float32 end to end)

- **Date (UTC) / duration:** 2026-12-12T16:34:19Z / 334.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c592568f90b49111046af5ab1a5751016d6ea0b4 / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

Native Qwen3-VL (qwen3vl_merger + DeepStack + interleaved M-RoPE): prompt ids vs Qwen3VLProcessor; soft tokens and 3 DeepStack lists vs float64 Qwen3VLVisionModel on the same mmproj weights; 48-token greedy answer vs float32 Qwen3VLForConditionalGeneration on the same GGUF weights; two grounded picture questions.

## How it was run

ggml-org/Qwen3-VL-2B-Instruct-GGUF Q8_0 + mmproj Q8_0 (fetch id qwen3-vl-2b-gguf) converted with --policy q8_0; refs from qwen3vl_ref.py and qwen3vl_text_ref.py (transformers 5.27.1, torch CPU); picture shapes-384x256.png from make_shapes384.py (smart_resize fixed point).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 334.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c592568f90b4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/make_shapes384.py`: other evidence
- `artifacts/q3vl-probe-PROBE_NO_DS.log`: other evidence
- `artifacts/q3vl-probe-PROBE_NO_IL.log`: other evidence
- `artifacts/qwen3vl_ref.py`: other evidence
- `artifacts/qwen3vl_text_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_163419Z_runtime-vision_c592568`
