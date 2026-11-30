# 2026-11-30_090328Z_runtime-training_b9bae9a — NRT-9 native LoRA training on Qwen 2.5 0.5B with replay rows (fixed wrong-base check)

- **Date (UTC) / duration:** 2026-11-30T09:03:28Z / 166.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b9bae9afe9acd8b3d2c99e882435a76eb7e17052 / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

Real training run as before; wrong-base check now applies the update to another valid model (Qwen3-Embedding .nexus); plus lora_native.rs with the real model

## How it was run

python3 -I tests/real/runtime/test_lora_real.py; cargo test --release -p nexus-runtime --test lora_native with NEXUS_REAL_TRAIN_MODEL

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 166.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b9bae9afe9ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_090328Z_runtime-training_b9bae9a`
