# 2026-12-01_095500Z_runtime-deepseek-671b_aff73b8 — 671B DeepSeek-V3 on the PC: batched prefill A/B (batched slower from disk)

- **Date (UTC) / duration:** 2026-12-01T09:55:00Z / not recorded
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 batched MLA/MoE prefill)
- **Commit / branch / PR:** aff73b87d3929335481dd6df93643779fbd2d1ac / not recorded
- **Area / components under test:** runtime-deepseek-671b (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether NRT-4 batched MLA/MoE prefill speeds up the 671B model memory-mapped from disk (377.8 GB Q4_0, larger than the 96 GB RAM): same prompt token by token, batched, token by token again.

## How it was run

nexus-runtime run on the fused Q4_0 split GGUF, --chat, --max-tokens 8, greedy; NEXUS_BATCHED_FORWARD=0 for token by token; watchdog at 40 GB private / 25 min.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Same answer in all runs (' The capital of France is Paris.'). Time to first token: token by token 210 s and 200 s, batched 423 s. Decode unchanged (10-17 s per token). Private memory 2.0 GB in all runs.

passed 0, failed 1, skipped not counted.

## Failures and analysis

Batched prefill was about 2x SLOWER than token by token on this model. It is 2.7x faster on the 16B Lite held in RAM (2026-12-01_095915Z_runtime-deepseek_aff73b8), so the loss is specific to weights paged in from disk. The working set grew slowly in the batched run, which points at slower paging; not yet profiled. Follow-up: a profiled run with NEXUS_LAYER_PROFILE (commit ebd4065).

## Verdict: fail

The goal (faster prefill on the 671B) was not met; answers were correct.

## How to reproduce

Check out commit `aff73b87d392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_ab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_095500Z_runtime-deepseek-671b_aff73b8`
