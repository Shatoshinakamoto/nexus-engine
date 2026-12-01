# 2026-12-01_014503Z_runtime-ogec_70c4366 — OGEC-1 full vs tiled vs TAESD decode of SD latents, real photos, CPU

- **Date (UTC) / duration:** 2026-12-01T01:45:03Z / 2155.5 s
- **Requested by / task or thread:** OGEC-1
- **Commit / branch / PR:** 70c4366cbec36b79a34355abecd3135aa6dbd94f (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Spec 3.1 tiled micro-VAE decoding: time, peak memory and picture quality of the full sd-vae-ft-mse decoder, the same decoder over overlapping latent tiles, and the TAESD tiny decoder, on the same latents from 5 public photos at 512 and 768 px.

## How it was run

Models: stabilityai/sd-vae-ft-mse and madebyollin/taesd (MIT, pinned in scripts/real/models.lock.json). Photos: COCO val2017 000000039769/000000000139/000000000632, HF documentation-images bee.jpg and diffusers/astronaut.jpg, centre-cropped. Each decode in its own process, OGEC_RUNS=1, 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2155.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release -p nexus-runtime --example ogec_decode_bench; OGEC_RUNS=1 python3 tests/real/runtime/ogec_decode_measure.py --bench target/release/examples/ogec_decode_bench --vae <sd-vae-ft-mse> --taesd <taesd>/taesd_decoder.safetensors --images <photos> --sides 512 768 --tiles 32:8 64:8 --out <dir>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_014503Z_runtime-ogec_70c4366`
