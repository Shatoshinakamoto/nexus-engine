# 2026-12-02_005540Z_runtime-vision_cc71047 — SmolVLM-256M reads pictures natively (idefics3 projector), soft tokens vs NumPy reference

- **Date (UTC) / duration:** 2026-12-02T00:55:40Z / 21.4 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5 SmolVLM)
- **Commit / branch / PR:** cc710479cfb9ac02d2536e78566471f0730e142e / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-5: a second vision family. SmolVLM's SigLIP encoder + pixel-shuffle projector + chat format run natively from the llama.cpp GGUF and mmproj. Checks grounded answers on two pictures, text chat, and the 64 soft tokens of bee.png against an independent float64 NumPy implementation of the Hugging Face formulas (artifacts/idefics3_ref.py).

## How it was run

ggml-org/SmolVLM-256M-Instruct-GGUF Q8_0 + f16 mmproj (pinned in models.lock.json). Pictures: bee.png (bumblebee on a pink cosmos flower) and coco.png (two cats and two remotes on a pink blanket). Greedy decoding. Reference: python3 -I idefics3_ref.py mmproj bee.png bee_ref.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 21.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cc710479cfb9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/idefics3_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005540Z_runtime-vision_cc71047`
