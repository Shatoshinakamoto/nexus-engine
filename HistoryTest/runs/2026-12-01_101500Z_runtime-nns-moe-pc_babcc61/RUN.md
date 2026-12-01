# 2026-12-01_101500Z_runtime-nns-moe-pc_babcc61 — Qwen3-Coder-30B-A3B expert mass over 1,024 WikiText-2 tokens (PC)

- **Date (UTC) / duration:** 2026-12-01T10:15:00Z / 2304.0 s
- **Requested by / task or thread:** NNS-3 longer-text expert mass
- **Commit / branch / PR:** babcc61d406d68321015351a203a6a175188145b / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-moe-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Checks whether expert mass 0.8 holds up on a longer text (1,024 WikiText-2 test tokens) on a large MoE model, before suggesting it as a setting.

## How it was run

Detached worktree on A:, cargo test --release -p nexus-runtime --test nns_moe real_moe_model_gate_table -- --ignored --nocapture with NEXUS_NNS_MOE_MODEL (Qwen3-Coder-30B-A3B GGUF via direct load), NEXUS_NNS_EVAL_FILE (WikiText-2 test, 248 paragraphs, 178,058 bytes, SHA-256 477569f2...), NEXUS_NNS_EVAL_TOKENS=1024, NEXUS_NNS_MOE_ROWS=mass.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off row only: perplexity 6.893, 1256.9 ms/token. The run then stopped: Windows could not commit memory for a new worker thread (os error 1455, page file too small). Test time 2,187 s plus a 1 min 57 s build.

passed 0, failed 1, skipped not counted; duration 2304.0 s.

## Failures and analysis

Commit limit 158 GB (96 GB RAM + 64 GB page file); 27.8 GB free. A background sync process held about 81 GB of committed memory; the model uses about 31 GB. Not a runtime bug: an out-of-memory on the machine. No mass rows were measured.

## Verdict: partial

No reason recorded.

## How to reproduce

Free memory on the PC, then run the same command; see docs/commands/fetch-wikitext-eval.md for the eval file.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-mass-1024.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101500Z_runtime-nns-moe-pc_babcc61`
