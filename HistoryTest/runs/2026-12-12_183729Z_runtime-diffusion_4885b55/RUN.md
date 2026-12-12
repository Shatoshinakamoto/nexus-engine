# 2026-12-12_183729Z_runtime-diffusion_4885b55 — PRC-20 SDXL unit tests (sdxl, deep-cache U-Net, SD 2, image route)

- **Date (UTC) / duration:** 2026-12-12T18:37:29Z / 259.2 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 4885b550397c8fa44b6e1a3dc6dce77d89b885cd / main
- **Area / components under test:** runtime-diffusion (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the native SDXL module (config allow-lists, Euler numbers vs diffusers, streaming safetensors reader refusals, text_time U-Net refusals), the shared U-Net (SD 2 path still bit-identical to candle) and the image route limits/sampler mapping.

## How it was run

cargo test --release -p nexus-runtime --lib on the four module filters

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped 1 (tests); exit code 0; duration 259.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib -- image_diffusion_sdxl unet_deepcache image_diffusion_sd:: image_produce

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_183729Z_runtime-diffusion_4885b55`
