# 2026-12-08_092835Z_unx-run09-lora-reference_5599e20 — RUN-09 native LoRA merge vs diffusers+peft, same noise

- **Date (UTC) / duration:** 2026-12-08T09:28:35Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 5599e20de41b715d7e34299f79d551815b90aaf9 / not recorded
- **Area / components under test:** unx-run09-lora-reference (eval test)
- **Machine:** cloud container

## What was tested and why

Checks that NEXUS's native LoRA merge (image_lora.rs, kohya format, alpha/rank scaling) gives the same image as diffusers 0.35.2 + peft 0.22.0 loading the same adapter values. Also checks the adapter changes the image (differs from base).

## How it was run

SD 2.1-base, 256 px, 20 DDIM steps, guidance 7.5, seed 5, prompt 'a lighthouse on a rocky coast, photo'. Synthetic rank-4 LoRA from scripts/real/make_test_lora.py (seed 1, scale 0.05, alpha 2) over U-Net attention q/k/v/out and text-encoder q/v; kohya file for NEXUS (examples/lora_probe.rs, weight 1.0) and PEFT file with identical values for diffusers at weight 0.5 (= kohya alpha/rank). Reference uses the ported native noise (sd_reference_compare.py --lora).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

NEXUS vs diffusers: max_abs 1/255, mean 0.0065, PSNR 70.0 dB, SSIM 0.99996 (tolerance max<=2, SSIM>=0.99 met). NEXUS LoRA vs NEXUS base: SSIM 0.737, mean_abs 14.5 (adapter has a visible effect). Reference 32 s; native render ~110 s each (4 vCPU).

passed 2, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

First attempt (same day, archived separately) used the kohya file in diffusers, which refused its text-encoder half; the PEFT file holds the same tensor values (checked: max difference 0).

## How to reproduce

python -I scripts/real/make_test_lora.py --model-dir <sd21-base> --out k.safetensors; ... --format peft --out p.safetensors; cargo run --release -p nexus-runtime --example lora_probe -- <sd21-base> 256 20 5 'a lighthouse on a rocky coast, photo' nexus_lora.png k.safetensors=1.0; python -I scripts/real/sd_reference_compare.py --model-dir <sd21-base> --nexus-png nexus_lora.png --prompt ... --size 256 --steps 20 --seed 5 --lora p.safetensors=0.5 --also-compare nexus_base=nexus_base.png --out-json cmp.json --out-png ref.png

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log_ref_clean.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/cmp_lora.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_092835Z_unx-run09-lora-reference_5599e20`
