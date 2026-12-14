# 2026-12-12_184210Z_runtime-diffusion_4885b55 — PRC-20 real SDXL base: text encoders + one U-Net pass vs diffusers float32 (512)

- **Date (UTC) / duration:** 2026-12-12T18:42:10Z / 55.8 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 4885b550397c8fa44b6e1a3dc6dce77d89b885cd / main
- **Area / components under test:** runtime-diffusion (integration test)
- **Machine:** cloud container

## What was tested and why

Real stabilityai/stable-diffusion-xl-base-1.0 (pinned 46216598, half files read as f32): context + pooled + time ids of both CLIP encoders, then one guided U-Net pass at 512 x 512 (64 x 64 latent) on the first Euler timestep, vs diffusers float32.

## How it was run

tests/real/runtime/run_sdxl_parity.sh stages (Rust and Python load the 10.3 GB f32 U-Net one after the other)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 55.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

PY=<venv python> SDXL_DIR=<sdxl-base> tests/real/runtime/run_sdxl_parity.sh stages

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_184210Z_runtime-diffusion_4885b55`
