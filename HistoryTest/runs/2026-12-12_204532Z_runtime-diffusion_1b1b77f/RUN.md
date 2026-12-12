# 2026-12-12_204532Z_runtime-diffusion_1b1b77f — PRC-20 speed: real SDXL 512 full parity + timing with fast kernels

- **Date (UTC) / duration:** 2026-12-12T20:45:32Z / 469.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1b1b77f214dc089d532cb4d61b41228a8c90dd05 / not recorded
- **Area / components under test:** runtime-diffusion (integration test)
- **Machine:** cloud container

## What was tested and why

Real SDXL base, 512x512, 20 Euler steps, cfg 5, seed 42: NEXUS low-memory run (fast kernels + gemm AVX-512) vs diffusers fp32; times both

## How it was run

tests/real/runtime/run_sdxl_parity.sh full

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 469.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1b1b77f214dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_204532Z_runtime-diffusion_1b1b77f`
