# 2026-12-08_035000Z_qa05-sd-drift_db478fd — SD 2.1 vs diffusers: drift source found (tanh GELU) and fixed

- **Date (UTC) / duration:** 2026-12-08T03:50:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM thread (UNX-QA-05)
- **Commit / branch / PR:** db478fda3b650ae5ae4acc9830746665a10f079c / not recorded
- **Area / components under test:** qa05-sd-drift (eval test)
- **Machine:** cloud container

## What was tested and why

UNX-QA-05: the native SD 2.1-base picture differed from the diffusers reference (SSIM 0.9891, max 120/255). Find whether float32 drift or an implementation difference caused it, fix it, and re-measure against the stated tolerance (mean <= 2/255 and SSIM >= 0.99; max <= 2/255 for the strict reading).

## How it was run

Same request as run 2026-12-07_214230Z (prompt 'a lighthouse on a rocky coast at sunset, oil painting', negative 'blurry', 512x512, 25 DDIM leading steps, guidance 7.5, seed 42, NEXUS SplitMix64 noise fed to diffusers). Step 1: diffusers reference in float64 (--ref-dtype float64) vs the float32 reference. Step 2: diffusers with candle's tanh GELU patched into the CLIP MLP and U-Net GEGLU (--gelu-tanh both) vs the old NEXUS picture. Step 3: NEXUS fixed to the exact (erf) GELU via vendored candle SD blocks (crates/nexus-runtime/src/sd_blocks), picture rendered over POST /v1/nexus/image/generate and compared with the float32 and float64 references. Unit tests: cargo test -p nexus-runtime --lib -- unet_deepcache image_diffusion_sd. diffusers 0.35.2, torch 2.9.1+cpu, 4 vCPU cloud.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

float64 vs float32 reference: max 1/255, SSIM 0.999998 (float rounding is NOT the cause). Old NEXUS vs reference with tanh GELU: max 1/255, SSIM 0.999993 (the approximate GELU is the whole cause). Fixed NEXUS vs float32 reference: max 1/255, mean 0.0009/255, PSNR 78.5 dB, SSIM 0.9999966; vs float64 reference: max 1/255, SSIM 0.9999961. Strict tolerance (max <= 2/255, SSIM >= 0.99) met. Fixed vs old NEXUS: max 120, SSIM 0.9891 (old pictures change). Render 378 s; float64 reference 320 s; unit tests 6/6 pass.

passed 7, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Tolerance met after the fix; root cause proven by the tanh-patched reference.

## How to reproduce

Build release, serve with sd21-base in the models dir, POST /v1/nexus/image/generate with the body above; then python3 -I scripts/real/sd_reference_compare.py --model-dir <sd21-base> --nexus-png <png> --prompt '...' --negative blurry --size 512 --steps 25 --guidance 7.5 --seed 42 [--ref-dtype float64] [--gelu-tanh both] --out-json r.json --out-png ref.png. NEXUS_SD_GELU=tanh gives the old pictures.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nexus_exact_seed42.png`: other evidence
- `artifacts/reference_f64_seed42.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/compare.json`: result file
- `results/report_f64.json`: result file
- `results/report_tanh_both.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_035000Z_qa05-sd-drift_db478fd`
