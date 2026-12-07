# 2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359 — NNS-7 DeepCache inner U-Net feature cache on SD 2.1-base: negative

- **Date (UTC) / duration:** 2026-12-07T22:53:46Z / not recorded
- **Requested by / task or thread:** Neuro-Synaptic thread, NNS-7 part 2
- **Commit / branch / PR:** 50c835914a2a5fe28ba7783a5fe30c6908da09f5 / not recorded
- **Area / components under test:** runtime-nns-deepcache-real (bench test)
- **Machine:** cloud container

## What was tested and why

DeepCache-style cache inside the SD 2 U-Net (unet_deepcache.rs): a full step stores every up-block output; a shallow step runs only the outer 1 or 2 down/up blocks and reuses the deeper features. Compared with the whole-step cache adaptive=0.1 (part 1) and off, on the plan's three fixed prompts.

## How it was run

SD 2.1-base fp16 files read as f32 (sd2-community mirror, pinned in scripts/real/models.lock.json), 512x512, 20 DDIM steps, guidance 7.5, 4 vCPU cloud. NEXUS_NNS_STEP_SETTINGS=adaptive=0.1,deep=3,deep=3:2,deep=5. PSNR and mean absolute difference (0-255) against the off picture. The test also checks that off equals generate() (new U-Net type, same pixels path).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Mean over 3 prompts: off 328 s; adaptive=0.1 1.94x, PSNR 25.7 dB, MAD 10.8; deep=3 1.36x, 22.0 dB, 15.0; deep=3:2 1.16x, 23.6 dB, 11.9; deep=5 1.45x, 19.4 dB, 20.9. A shallow pass with depth 1 costs about 60 % of a full pass on CPU (the outer 64x64 blocks with 4096-token attention dominate). Equality check off == generate passed. Side-by-side pictures in artifacts/ (off, adaptive=0.1, deep=3, deep=3:2, deep=5).

passed 1, failed 0, skipped not counted.

## Failures and analysis

Negative result: DeepCache is slower and further from the off picture than the existing whole-step adaptive=0.1 cache at every setting; deep modes also changed background texture (wood planks turned vertical on prompt 0). Kept as an opt-in research mode.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `50c835914a2a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/deep_cmp0.png`: other evidence
- `artifacts/deep_cmp1.png`: other evidence
- `artifacts/deep_cmp2.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/deep_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/deep_run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359`
