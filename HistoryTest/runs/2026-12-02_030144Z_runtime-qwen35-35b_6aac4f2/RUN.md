# 2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2 — Qwen3.5 35B-A3B MoE native on the owner's PC, thinking-aware chat check

- **Date (UTC) / duration:** 2026-12-02T03:01:44Z / 848.0 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3 Qwen3.5 35B)
- **Commit / branch / PR:** 6aac4f2c6466427162c4363c9b66fefbe4eae1c4 / not recorded
- **Area / components under test:** runtime-qwen35-35b (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

NRT-3 rerun of qwen35_native on the real Qwen3.5 35B-A3B after the chat check was changed to allow a <think> block (the first PC run, 2026-12-02_024142Z, ran out of its 24-token budget inside the thinking).

## How it was run

Owner's PC (Ryzen 9 5900X 12C/24T, 95.9 GB RAM, 81.2 GB free), CPU only, detached worktree of 6aac4f2 on A:. Model unsloth/Qwen3.5-35B-A3B-GGUF rev bc014a17 Q4_K_M, SHA-256 3b46d1066bc91cc2d613e3bc22ce691dd77e6f0d33c9060690d24ce6de494375 re-checked before the run (match). cargo test --release -p nexus-runtime --test qwen35_native -- --nocapture --test-threads 1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed, 0 failed in 844.5 s. Completion -> ' Paris.\nThe capital of France is' (8 tokens, 10.0 s including load). Chat 17 + 25 -> thinking block that works out 42, then '42' (183 tokens, 182.6 s, about 1 s per token). Peak working set 52.15 GB, peak private 33.36 GB. logits_match_the_reference reported ok but was a skip (no reference file for 35B).

passed 3, failed 0, skipped not counted; duration 848.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `6aac4f2c6466` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/q35_pc2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2`
