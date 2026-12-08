# 2026-12-08_095052Z_unx-run09-lora-live_2d35387 — RUN-09 LoRA adapters on the image route + measured CLIP quality score

- **Date (UTC) / duration:** 2026-12-08T09:50:52Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 2d35387349d4382539f87506cf460b3fca4b085d / not recorded
- **Area / components under test:** unx-run09-lora-live (e2e test)
- **Machine:** cloud container

## What was tested and why

End to end over HTTP: LoRA parts merged natively into SD 2.1, equal to diffusers+peft from the same noise; base restored without the part; weight 0 equals base; eight named refusals; quality score of six native pictures by independent CLIP.

## How it was run

Throw-away server on loopback, models folder with sd21-base, safety classifiers, image-adapters/test-kohya.safetensors (synthetic rank-4 fixture, make_test_lora.py seed 1). 256 px, 20 steps, seed 5, DDIM, cfg 7.5. Quality set: 6 prompts, 256 px, 20 UniPC steps, seeds 100-105, CLIP ViT-B/32 (transformers 4.57.3) own prompt vs 5 decoys. tests/real/production/live_image_lora.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

6/6 checks. LR-020 NEXUS LoRA vs diffusers+peft: max 1/255, SSIM 0.99996, PSNR 70 dB. LR-021 LoRA vs base SSIM 0.737 (adapter visible); weight 0 vs base max 0. LR-010 eight refusals named (misfit/no-LoRA files answered 500 generation-failed:part-does-not-fit-base at this commit; changed to 400 in the next commit). QS-001 mean CLIP score 0.285, mean margin over best decoy 0.082, retrieval 6/6 (256 px; SD 2.1 at 512 px scores higher).

passed 6, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I tests/real/production/live_image_lora.py --bin target/release/nexus-runtime --models-dir <models> --work <dir> --ref-python <venv>/bin/python --clip-dir <clip-vit-b32> --adapter test-kohya --peft-file <peft fixture> --peft-weight 0.5

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cmp.json`: other evidence
- `artifacts/quality.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/live_clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_095052Z_unx-run09-lora-live_2d35387`
