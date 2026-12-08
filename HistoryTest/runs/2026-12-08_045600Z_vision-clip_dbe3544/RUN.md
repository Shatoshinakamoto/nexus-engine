# 2026-12-08_045600Z_vision-clip_dbe3544 — Native CLIP image embeddings and zero-shot labels vs transformers

- **Date (UTC) / duration:** 2026-12-08T04:56:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM thread (UNX-RUN-16)
- **Commit / branch / PR:** dbe35446a1d4fb156c2da298d42a1ab4eaaae511 / not recorded
- **Area / components under test:** vision-clip (e2e test)
- **Machine:** cloud container

## What was tested and why

UNX-RUN-16: the vision-encoder backend now runs in the runtime (vision_clip.rs, candle CLIP): image and text embeddings and zero-shot labels, checked against Hugging Face transformers on the same weights.

## How it was run

Weights: OpenAI CLIP ViT-B/32 (MIT) from sentence-transformers/clip-ViT-B-32@327ab6726d33 (0_CLIPModel safetensors) + tokenizer.json from openai/clip-vit-base-patch32@3d74acf9a28c (fetch ids clip-vit-base-patch32, clip-vit-base-patch32-tokenizer). Reference: scripts/real/clip_reference.py (transformers CLIPModel + CLIPImageProcessor, torch 2.9.1 CPU). Pictures: the QA-05 SD lighthouse (PNG and JPEG q90), an app screenshot from run 2026-11-23_135410Z, a drawn red circle. Live: tests/real/production/live_vision_clip.py with the release build of the working tree. Library tests: cargo test -p nexus-runtime --lib.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Live 9/9. Image embedding cosine to transformers: 1.0, 0.99967 (JPEG, decoder difference), 1.0, 1.0; text embeddings 1.0 x5; same top label for all 4 pictures (lighthouse, screenshot, red circle); zero-shot scores identical to 0.0 max difference; refusals named (no input 400, path as model name, 65 labels, bad picture, text labels without picture). Library tests 1108 passed, 0 failed, 5 ignored.

passed 10, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Native backend matches the reference engine.

## How to reproduce

fetch_models.py fetch clip-vit-base-patch32 clip-vit-base-patch32-tokenizer; hard-link the four files into <models>/clip-vit-b32/; run clip_reference.py with the labels, then live_vision_clip.py --reference <json> --image ...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clip.log`: log of the run
- `logs/rtlib3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/clipref_scores.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_045600Z_vision-clip_dbe3544`
