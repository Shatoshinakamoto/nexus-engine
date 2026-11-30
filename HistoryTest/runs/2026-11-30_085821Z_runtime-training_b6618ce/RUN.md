# 2026-11-30_085821Z_runtime-training_b6618ce — NRT-9 native LoRA training on Qwen 2.5 0.5B: real model learns a fact, adapter verified and applied natively

- **Date (UTC) / duration:** 2026-11-30T08:58:21Z / 108.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b6618ceafca89ea468f67a231729f93fac11bcf2 / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

train-lora teaches Qwen 2.5 0.5B (q8_0 .nexus from Ollama qwen2.5:0.5b) a made-up fact; held-out answers with the adapter, base control, unrelated-knowledge control, tampered/foreign update refusal, no overwrite; plus the Rust tests lora_native.rs (engine/trainer exactness on the real model, finite-difference gradients, adapter overlay equals trainer, .nxu round trip)

## How it was run

python3 -I tests/real/runtime/test_lora_real.py; cargo test --release -p nexus-runtime --test lora_native with NEXUS_REAL_TRAIN_MODEL

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 1, skipped 0 (tests); exit code 1; duration 108.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `b6618ceafca8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_085821Z_runtime-training_b6618ce`
