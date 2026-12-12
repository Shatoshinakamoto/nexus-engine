# 2026-12-12_185229Z_runtime-diffusion_4885b55 — PRC-20 live route: native SDXL through /v1/nexus/image/generate with the safety gate

- **Date (UTC) / duration:** 2026-12-12T18:52:29Z / 424.7 s
- **Requested by / task or thread:** PRC-20
- **Commit / branch / PR:** 4885b550397c8fa44b6e1a3dc6dce77d89b885cd (plus uncommitted changes) / main
- **Area / components under test:** runtime-diffusion (e2e test)
- **Machine:** cloud container

## What was tested and why

Release runtime serving real SDXL base with NEXUS_SDXL=1 + NEXUS_SDXL_LOW_MEMORY=1 and the ViT/DistilBERT safety classifiers: safety layer, named 1088-px refusal, a 512 x 512 20-step picture with provenance + output gate, route pixels identical to the probe's, and SDXL unused when NEXUS_SDXL is off.

## How it was run

python3 -I tests/real/production/live_sdxl_route.py target/release/nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 424.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_MODELS=<models> python3 -I tests/real/production/live_sdxl_route.py target/release/nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sdxl_fox_512.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_185229Z_runtime-diffusion_4885b55`
