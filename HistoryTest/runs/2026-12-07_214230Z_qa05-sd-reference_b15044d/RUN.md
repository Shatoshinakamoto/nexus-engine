# 2026-12-07_214230Z_qa05-sd-reference_b15044d — UNX-QA-05 NEXUS SD 2.1 DDIM vs diffusers reference from identical noise

- **Date (UTC) / duration:** 2026-12-07T21:42:30Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b15044d98b9527add108c3c2a4bbb88d2c149574 / not recorded
- **Area / components under test:** qa05-sd-reference (eval test)
- **Machine:** cloud container

## What was tested and why

Same prompt/negative/seed 42/512px/25 DDIM steps/guidance 7.5; diffusers 0.35.2 + torch 2.9.1 CPU fed the NEXUS SplitMix64 noise

## How it was run

scripts/real/sd_reference_compare.py (venv torch 2.9.1, diffusers 0.35.2)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Same picture and composition. PSNR 37.8 dB, SSIM 0.9891, mean abs 1.03/255, 92.2% of pixels within 2, 0.36% differ by more than 32, max abs 120 (edges of the lighthouse lamp and rocks). Tolerance max_abs<=2 and SSIM>=0.99 NOT met.

passed 0, failed 1, skipped not counted.

## Failures and analysis

SSIM 0.9891 < 0.99 and max_abs 120 > 2. Differences sit on high-contrast edges: float drift across 25 steps between candle f32 and torch CPU kernels. Not a sampler mismatch (picture identical in layout).

## Verdict: partial

No reason recorded.

## How to reproduce

python3 -I scripts/real/sd_reference_compare.py --model-dir <sd21-base> --nexus-png <png from live_image_jobs.py> --prompt 'a lighthouse on a rocky coast at sunset, oil painting' --negative blurry --size 512 --steps 25 --guidance 7.5 --seed 42 --out-json report.json --out-png ref.png

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/diff_x4.png`: other evidence
- `artifacts/qa05_nexus_seed42.png`: other evidence
- `artifacts/reference_seed42.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214230Z_qa05-sd-reference_b15044d`
