# 2026-12-08_081155Z_unx-run10-i2v-reference_60e1fd3 — RUN-10 image-to-video vs the diffusers img2img reference

- **Date (UTC) / duration:** 2026-12-08T08:11:55Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 60e1fd3688e2e108d955397a5093babfd5ce814f / not recorded
- **Area / components under test:** unx-run10-i2v-reference (eval test)
- **Machine:** cloud container

## What was tested and why

Does the NEXUS image-to-video first frame keep the client's picture as well as the reference SD 2.1 pipeline at the same strength, size, steps, guidance and seed?

## How it was run

scripts/real/img2img_reference.py: diffusers 0.35.2 StableDiffusionImg2ImgPipeline + DDIM on the same lighthouse picture, strength 0.35, 256 px, 20 steps, guidance 7.5, seed 3; CLIP ViT-B/32 image cosine and 32x32 change vs the picture, for diffusers, the NEXUS first frame from the final live run, and an unrelated render.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

diffusers 0.717, NEXUS 0.721, unrelated 0.544 (CLIP cos to the picture); 32x32 change diffusers 18.8, NEXUS 24.1. Pass rule: NEXUS within 0.05 of diffusers and 0.1 above unrelated.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

NEXUS keeps the picture as well as the reference pipeline (slightly better by CLIP, slightly worse by raw change, which the cross-frame motion adds).

## How to reproduce

venv python -I scripts/real/img2img_reference.py --sd-dir <sd21-base> --clip-dir <clip-vit-b32> --reference <picture> --gif <i2v gif> --unrelated <render png> --prompt '<prompt>' --out result.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/result.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_081155Z_unx-run10-i2v-reference_60e1fd3`
