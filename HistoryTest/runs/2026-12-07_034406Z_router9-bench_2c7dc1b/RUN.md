# 2026-12-07_034406Z_router9-bench_2c7dc1b — PC GPU rerun of the warm pool with the GPU-fit fix (7900 XT)

- **Date (UTC) / duration:** 2026-12-07T03:44:06Z / 300.0 s
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** 2c7dc1b2f42bb0432d01b984d074599d4fe4e08e / not recorded
- **Area / components under test:** router9-bench (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Verify that the warm pool now stays loaded on a 20 GB GPU after 3b5b996c (multi-model pools fit graphics memory, measured sizes, ollama_parallel). Owner typed yes in the thread and approved at the PC.

## How it was run

Windows 11 Pro, 24 CPUs, 95.9 GiB RAM, RX 7900 XT, Ollama 0.40.21, OLLAMA_NUM_PARALLEL=3 (pool.ollama_parallel 3). Worktree on A: at 2c7dc1b2. Bench target 3, num_ctx 16384, vram_gb 20 on qwen2.5:3b, qwen2.5-coder:7b, llama3.1, qwen2.5:14b, gpt-oss:20b; then pool apply (swarm-pc) and 2 chats.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Bench plan gpt-oss:20b + qwen2.5:3b, 17.08 of 18.25 GB measured. Pool test could: stayed loaded, 0 reloads, both answered in 557 ms. Applied pool: both fully in VRAM before and after; chats 45 (4.1 s) and 205 (4.7 s) correct; 0 evictions, nothing parked. Models passed/6: qwen2.5:3b 3, coder:7b 4, llama3.1 5, qwen2.5:14b 5, gpt-oss:20b 6. Orchestration: lead alone 2/2 3.4 s, swarm 2/2 8.8 s, smallest 1/2. Estimates 30-55% low for 4 of 5 models; measured sizes used. Unit tests 31/31 on PC.

passed not counted, failed not counted, skipped not counted; duration 300.0 s.

## Failures and analysis

Two router issues found and fixed in e23c014066d6d61901d5a17dcc078e5c82029a4d: plan after bench cut the small helper from candidates (found 1 model instead of 2), keeper measured_bytes null until the next check. No display problems.

## Verdict: pass

Main goal met: the planned pool stayed loaded on the GPU with no reloads and the swarm answered correctly.

## How to reproduce

Windows PC with Ollama: build nexus-router9 at 2c7dc1b2, set pool.vram_gb and pool.ollama_parallel, POST /api/bench/start {confirm_gpu:true,target:3,num_ctx:16384,vram_gb:20}, then /api/pool/apply with recommendation.pool.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/test.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/rerun-summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_034406Z_router9-bench_2c7dc1b`
