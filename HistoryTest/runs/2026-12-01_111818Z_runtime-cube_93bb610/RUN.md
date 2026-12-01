# 2026-12-01_111818Z_runtime-cube_93bb610 — RCR-8 early-exit self-speculation on real models (Qwen 2.5 0.5B, Gemma 2 2B, Granite 3 MoE)

- **Date (UTC) / duration:** 2026-12-01T11:18:18Z / 661.0 s
- **Requested by / task or thread:** RCR-8 cube folding
- **Commit / branch / PR:** 93bb6101 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** cloud container

## What was tested and why

Checks that early-exit drafts (first N layers + shared head) verified by the full model give token-for-token the same greedy output as plain decoding, and measures acceptance and speed.

## How it was run

cargo test --release -p nexus-runtime --test cube_folding real_models_fold_losslessly -- --ignored --nocapture with NEXUS_REAL_FOLD_MODELS set to the three model paths; 64 greedy tokens; exit at 1/2, 3/4 and ~92% depth; draft 2 and 4. Model sha256: gemma2 7462734796d67c40ecec2ca98eddf970e171dbb6b370e43fd633ee75b69abe1b, granite-moe 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 18 early-exit runs identical to plain greedy output (lossless). Acceptance: Qwen exit 22/24 0.87 (draft 2), Gemma 2 exit 24/26 0.57, Granite MoE exit 22/24 0.42; half-depth exits accept ~0. Speed on this CPU box is slower than plain decoding in every case (best: Qwen 10.56 vs 12.72 tok/s), because verification here is not cheaper than plain steps. Feature stays off by default.

passed 1, failed 0, skipped not counted; duration 661.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `93bb6101` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fold_real.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_111818Z_runtime-cube_93bb610`
