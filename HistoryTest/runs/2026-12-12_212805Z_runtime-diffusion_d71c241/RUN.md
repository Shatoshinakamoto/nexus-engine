# 2026-12-12_212805Z_runtime-diffusion_d71c241 — PRC-20 speed: SDXL U-Net pass + VAE decode timings before/after fast kernels

- **Date (UTC) / duration:** 2026-12-12T21:28:05Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d71c24162c94652dd67b61391d239540dd06b20b / not recorded
- **Area / components under test:** runtime-diffusion (bench test)
- **Machine:** cloud container

## What was tested and why

One guided SDXL U-Net pass (batch 2, 512 px) and one 512 px VAE decode: pre-change build (no AVX-512 gemm, candle kernels) vs now with kernels off and on; per-span totals

## How it was run

BASELINE_BIN=<sdxl_unet_profile built at d71c241 without gemm/pulp x86-v4> SDXL_DIR=<sdxl-base> tests/real/runtime/sdxl_speed_bench.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `d71c24162c94` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_212805Z_runtime-diffusion_d71c241`
