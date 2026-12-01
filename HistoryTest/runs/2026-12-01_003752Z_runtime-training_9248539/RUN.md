# 2026-12-01_003752Z_runtime-training_9248539 — train-lora --lr auto: three runs on Qwen 2.5 0.5B with one tuning profile

- **Date (UTC) / duration:** 2026-12-01T00:37:52Z / 162.0 s
- **Requested by / task or thread:** Build full native NEXUS runtime (train-lora --lr auto)
- **Commit / branch / PR:** 924853978fe1ff55988e14798b7aab063b6c12f1 / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

Per-model automatic training settings (auto_tune.rs from PR #374, wired into train-lora): three runs in a row on the same base, each choosing lr/rank/alpha from the profile and recording its held-out result and measured relative weight change.

## How it was run

python3 -I tests/real/runtime/test_lora_auto_lr_real.py target/release/nexus-runtime <qwen2.5-0.5b q8_0 .nexus from Ollama qwen2.5:0.5b>; 8 steps, batch 3, held-out set of 2

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 162.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_lora_auto_lr_real.py target/release/nexus-runtime <qwen2.5-0.5b.nexus>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_003752Z_runtime-training_9248539`
