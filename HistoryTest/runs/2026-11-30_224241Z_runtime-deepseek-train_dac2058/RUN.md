# 2026-11-30_224241Z_runtime-deepseek-train_dac2058 — DeepSeek-Coder-V2-Lite learns a fact by native LoRA training (swept, 4000 MiB budget, lr 5e-4, 13 steps)

- **Date (UTC) / duration:** 2026-11-30T22:42:41Z / 2574.0 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3b)
- **Commit / branch / PR:** dac205822c2f316288a086cda33e7bc3b7a3c6cd (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-deepseek-train (e2e test)
- **Machine:** cloud container

## What was tested and why

NRT-3b real run: the real nexus-runtime train-lora teaches DeepSeek-Coder-V2-Lite (16B MoE, MLA, q4_0) a made-up fact with replay rows, slice-swept under a 4000 MiB heap budget; the signed .nxu adapter then answers held-out paraphrases with the fact in native inference, keeps France->Paris, and tampered updates are refused. Third run: 211823Z exceeded the 5 % norm cap at lr 1e-3; 220730Z passed 5 of 6 at 10 steps (one held-out answer named the otter but not Pebble). No Ollama, llama.cpp or Python ML stack in the loop.

## How it was run

tests/real/runtime/test_lora_real.py with NEXUS_TRAIN_MODEL=DeepSeek-Coder-V2-Lite q4_0 .nexus (from Ollama deepseek-coder-v2:16b), NEXUS_TRAIN_REPLAY_SOURCE=fixed, NEXUS_TRAIN_MAX_RESIDENT_MB=4000, NEXUS_TRAIN_STEPS=13, NEXUS_TRAIN_LR=5e-4, batch 4, rank 8, BF16 export; 4 vCPU cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 1, skipped 0 (tests); exit code 1; duration 2574.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

NEXUS_TRAIN_MODEL=<dsc-v2-lite.nexus> NEXUS_TRAIN_REPLAY_SOURCE=fixed NEXUS_TRAIN_MAX_RESIDENT_MB=4000 NEXUS_TRAIN_STEPS=13 NEXUS_TRAIN_LR=5e-4 python3 -I tests/real/runtime/test_lora_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_224241Z_runtime-deepseek-train_dac2058`
