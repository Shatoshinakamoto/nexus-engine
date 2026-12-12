# 2026-12-12_184306Z_runtime-diffusion_4885b55 — PRC-20 real SDXL base 512 x 512, 20 Euler steps, guidance 5 vs diffusers float32

- **Date (UTC) / duration:** 2026-12-12T18:43:06Z / 562.4 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 4885b550397c8fa44b6e1a3dc6dce77d89b885cd / main
- **Area / components under test:** runtime-diffusion (e2e test)
- **Machine:** cloud container

## What was tested and why

Real SDXL base whole pipeline at 512 x 512 (20 Euler steps, cfg 5, seed 42, prompt 'a red fox in the snow, photo') in NEXUS low-memory mode vs diffusers float32 (text encoders freed first) from the same noise: first guided eps, final latents, pixels.

## How it was run

tests/real/runtime/run_sdxl_parity.sh full (SIDE=512 STEPS=20)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 562.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

PY=<venv python> SDXL_DIR=<sdxl-base> OUT=<dir> tests/real/runtime/run_sdxl_parity.sh full

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/full.safetensors.png`: other evidence
- `artifacts/full_diffusers.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_184306Z_runtime-diffusion_4885b55`
