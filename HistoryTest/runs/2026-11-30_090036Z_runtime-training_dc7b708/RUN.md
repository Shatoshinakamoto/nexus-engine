# 2026-11-30_090036Z_runtime-training_dc7b708 — NRT-9 native LoRA training on Qwen 2.5 0.5B with replay rows

- **Date (UTC) / duration:** 2026-11-30T09:00:36Z / 153.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc7b7088c01cd01cf8d1852a36864d3fe7238b85 / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

Same as the previous run, with 8 replay rows (the base model's own answers to unrelated questions) mixed into training and lr 5e-4, 16 steps; France stays held out as the forgetting check; plus lora_native.rs with the real model

## How it was run

python3 -I tests/real/runtime/test_lora_real.py; cargo test --release -p nexus-runtime --test lora_native with NEXUS_REAL_TRAIN_MODEL

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 1, skipped 0 (tests); exit code 1; duration 153.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `dc7b7088c01c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_090036Z_runtime-training_dc7b708`
