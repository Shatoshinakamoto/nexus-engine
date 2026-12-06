# 2026-12-06_112300Z_router9-bench_8b94fd5 — PC GPU benchmark on 8 local Ollama models (7900 XT 20 GB, 96 GB RAM)

- **Date (UTC) / duration:** 2026-12-06T11:23:00Z / 1200.0 s
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** 8b94fd52e088830765a7dcc64c08c3b8fe8e1e57 / not recorded
- **Area / components under test:** router9-bench (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

First real-PC run of the 9router setup benchmark with the owner's own Ollama models: per-model could/couldn't, warm pool test, lead vs swarm vs smallest, swarm-pc combo chats. Owner approved the GPU run in the thread (typed yes 11:25 UTC).

## How it was run

Windows 11, 24 CPUs, 95.9 GiB RAM, Radeon RX 7900 XT 20 GB, Ollama 0.40.21 with OLLAMA_MAX_LOADED_MODELS=3 and OLLAMA_NUM_PARALLEL=3, rustc 1.99.1. Detached worktree on A: at origin/main 8b94fd52 (contains d1d10a74); release nexus-router9 on 127.0.0.1:20129, ollama-local only. Bench: target 3, num_ctx 16384, vram_gb 20, task_timeout 600 s; models llama3.2:1b, qwen2.5:3b, qwen2.5-coder:7b, llama3.1:latest, gemma3:12b, qwen2.5:14b, gpt-oss:20b, qwen3-coder:30b. Then pool apply as swarm-pc and 2 chats.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit tests on PC 30/30. Per model passed/6: llama3.2:1b 3, qwen2.5:3b 3, qwen2.5-coder:7b 4, llama3.1 8B 5, gemma3:12b 4 (no tools), qwen2.5:14b 5, gpt-oss:20b 6 (only model to pass code; 78-95 tok/s), qwen3-coder:30b 5. Orchestration all 2/2: lead alone gpt-oss:20b 29.5 s, swarm 3.4 s, qwen2.5:14b alone 46.2 s. Pool test couldn't: all 3 loaded and answered but 2 reloads, not kept together. swarm-pc chats both correct (45 in 68.5 s, 205 in 37.5 s) but Ollama held one model at a time; gpt-oss:20b parked after 3 evictions. Auto-fill: discover found Ollama (49 local models; 11 cloud-only skipped), /api/models listed the same 49. NEXUS runtime not running on the PC, not tested.

passed not counted, failed not counted, skipped not counted; duration 1200.0 s.

## Failures and analysis

Product fault: planner budgeted RAM+VRAM (64 GiB) for 3 models but Ollama on a 20 GB GPU unloads rather than spill, and OLLAMA_NUM_PARALLEL=3 tripled KV (qwen2.5:14b measured 18.4 GB vs 12.6 GB estimate). Pool apply also left pool.vram_gb at 0. Fixed in 3b5b996c (GPU-only budget for 2+ models, measured sizes, pool.ollama_parallel, apply saves vram_gb). Earlier the same day the Windows probe under-counted RAM during a 671B compile (fixed d1d10a74).

## Verdict: partial

Benchmark ran end to end and every task has a verdict, but the warm pool did not stay loaded on this GPU: partial. Fix committed; PC rerun pending.

## How to reproduce

On a Windows PC with Ollama: build nexus-router9 at 8b94fd52, POST /api/bench/start with the body in How (confirm_gpu true), GET /api/bench.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/test-r9.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/bench-pc-summary.json`: result file
- `results/results/plan-after.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_112300Z_router9-bench_8b94fd5`
