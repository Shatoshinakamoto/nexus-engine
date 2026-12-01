# 2026-12-01_001000Z_runtime-deepseek-671b_d7a2639 — 671B DeepSeek-V3 generates natively in nexus-runtime from the fused Q4_0 split GGUF (zero-copy)

- **Date (UTC) / duration:** 2026-12-01T00:10:00Z / not recorded
- **Requested by / task or thread:** Build full native NEXUS runtime (671B native run)
- **Commit / branch / PR:** d7a2639712097b377c0a936ce5841a0d00127f59 / not recorded
- **Area / components under test:** runtime-deepseek-671b (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

First native NEXUS generation from the 671B DeepSeek model: nexus-runtime loads the 9-shard fused Q4_0 GGUF directly (split-set support, PR #372) with every tensor used in place, runs MLA + DeepSeek MoE natively and answers two fixed questions. No Ollama or llama.cpp in the loop.

## How it was run

Owner's PC (Ryzen 9 5900X, 96 GB RAM), worktree on A: at d7a26397, cargo build --release -p nexus-runtime; nexus-runtime run <fused-00001-of-00009.gguf> --chat with two prompts, greedy, under a memory/time watchdog. Step 3a on 4d063722 (Q4_K_M shard 1, before split support) kept as the expected refusal.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

France: ' The capital of France is Paris. It' (8-token limit); 12x12: ' 12 times 12 is 144.'; 45395 of 45395 tensors in place, 0 MiB transcoded; TTFT 141 s / 172 s (prefill about 11 s per prompt token from QLC-backed mmap), about 9-12 s per later token; active_ratio 0.057; private memory 2.0 GB, no swapping.

passed 2, failed 0, skipped not counted.

## Failures and analysis

Step 3a (pre-#372, Q4_K_M shard 1 only) refused as expected: missing ffn_norm in layer 9; 77.6 GB transcoded. Not a failure of the tested commit.

## Verdict: pass

No reason recorded.

## How to reproduce

On a machine with the fused 671B Q4_0 split GGUF: cargo build --release -p nexus-runtime at d7a26397 or later; nexus-runtime run <fused-00001-of-00009.gguf> --chat --prompt 'What is the capital of France?' --max-tokens 8

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_001000Z_runtime-deepseek-671b_d7a2639`
