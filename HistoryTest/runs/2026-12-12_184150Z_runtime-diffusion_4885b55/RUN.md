# 2026-12-12_184150Z_runtime-diffusion_4885b55 — PRC-20 SDXL reduced-size full-pipeline parity vs diffusers float32

- **Date (UTC) / duration:** 2026-12-12T18:41:50Z / 19.7 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 4885b550397c8fa44b6e1a3dc6dce77d89b885cd / main
- **Area / components under test:** runtime-diffusion (integration test)
- **Machine:** cloud container

## What was tested and why

Whole SDXL pipeline (both text encoders, text_time U-Net, Euler loop with guidance, VAE) on a reduced-size random SDXL folder vs diffusers StableDiffusionXLPipeline float32 from the same noise; 3 requests (guided square, guided non-square + negative prompt, unguided tall).

## How it was run

tests/real/runtime/run_sdxl_parity.sh tiny (make-tiny copies the real SDXL tokenizers + scheduler config; weights random, seed 0)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 19.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

PY=<venv python> SDXL_DIR=<sdxl-base> tests/real/runtime/run_sdxl_parity.sh tiny

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_184150Z_runtime-diffusion_4885b55`
