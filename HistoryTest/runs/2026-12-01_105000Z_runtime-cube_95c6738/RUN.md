# 2026-12-01_105000Z_runtime-cube_95c6738 — RCR-6 real models: rollback over an injection is exact

- **Date (UTC) / duration:** 2026-12-01T10:50:00Z / not recorded
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 95c6738a50838802ef64692605e091094598e536 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** cloud container

## What was tested and why

Real-weight check of RCR-6 session checkpoints: Qwen 2.5 0.5B q8_0 .nexus, Gemma 2 2B GGUF (blob sha256 7462734796d67c40ecec2ca98eddf970e171dbb6b370e43fd633ee75b69abe1b) and Granite 3 MoE 1B GGUF (blob sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9): greedy counting prompt, checkpoint after 10 tokens, inject an instruction, decode 12 more, roll back, finish 40 tokens; compare with a run that never injected.

## How it was run

NEXUS_REAL_ROLLBACK_MODELS=<paths> cargo test --release -p nexus-runtime --test cube_rollback real_models -- --nocapture (4 vCPU cloud).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All three models: the rolled-back answer is token-identical to the answer without the injection (40 tokens each, rolled back over 6-7 injected + 12 generated tokens).

passed 3, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

See how.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rollback_real.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105000Z_runtime-cube_95c6738`
