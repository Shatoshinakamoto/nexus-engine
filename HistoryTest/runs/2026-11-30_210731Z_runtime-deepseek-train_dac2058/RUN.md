# 2026-11-30_210731Z_runtime-deepseek-train_dac2058 — DeepSeek LoRA trainer exactness: lora_deepseek + lora_native + mla_native

- **Date (UTC) / duration:** 2026-11-30T21:07:31Z / 25.4 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3b)
- **Commit / branch / PR:** dac205822c2f316288a086cda33e7bc3b7a3c6cd / not recorded
- **Area / components under test:** runtime-deepseek-train (unit test)
- **Machine:** cloud container

## What was tested and why

NRT-3b: the native LoRA trainer now computes DeepSeek-V2/V3 (MLA attention, DeepSeek MoE). Checks trainer logits equal the engine (synthetic V2 and V3, resident and swept), gradients equal f64 finite differences on every adapted projection, swept training equals resident, training lowers loss and the engine with the adapter installed reproduces the trainer, and on the real DeepSeek-Coder-V2-Lite 2-block cut the trainer matches the engine. lora_native and mla_native re-run for regressions.

## How it was run

cargo test --release -p nexus-runtime --test lora_deepseek --test lora_native --test mla_native -- --nocapture, with NEXUS_REAL_DEEPSEEK_MODEL set to the 2-block cut of DeepSeek-Coder-V2-Lite (q4_0, from Ollama deepseek-coder-v2:16b)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0; exit code 0; duration 25.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_DEEPSEEK_MODEL=<2-block DeepSeek .nexus> cargo test --release -p nexus-runtime --test lora_deepseek --test lora_native --test mla_native -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_210731Z_runtime-deepseek-train_dac2058`
