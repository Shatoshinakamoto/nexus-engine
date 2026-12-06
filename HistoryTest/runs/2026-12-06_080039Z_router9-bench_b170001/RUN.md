# 2026-12-06_080039Z_router9-bench_b170001 — Setup benchmark run 2 on 5 local models (could/couldn't per task)

- **Date (UTC) / duration:** 2026-12-06T08:00:39Z / 399.0 s
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** b170001f901724216928ba900a9269d18e48cc72 / not recorded
- **Area / components under test:** router9-bench (bench test)
- **Machine:** cloud container

## What was tested and why

Rerun of the setup benchmark on the fixed build: per-model could/couldn't, warm pool of 3 kept loaded and answering at once, orchestration lead alone vs swarm vs smallest.

## How it was run

Release nexus-router9 built 08:00:35 UTC from exactly the router code committed in b170001f901724216928ba900a9269d18e48cc72. CPU-only cloud box, 4 vCPU, 15 GiB, Ollama 0.40.21, OLLAMA_MAX_LOADED_MODELS=3; target 3, num_ctx 16384, task_timeout 600 s.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Per model passed/6: qwen2.5:0.5b 4 (no math, code), qwen3:0.6b 4 (no code, tool), llama3.2:1b 3 (no math, code, tool), qwen3:1.7b 5 (no code), llama3.2:3b 4 (no math, code). Plan: qwen3:1.7b lead + llama3.2:3b worker + qwen2.5:0.5b fast, 8.4 of 9.3 GiB. Pool test could: 3 loaded, 0 reloads, all answered READY concurrently in 10.6 s, measured 8.1 GiB. Orchestration: lead alone 1/2 in 61 s, swarm 1/2 in 108 s, smallest alone 0/2. Recommendation: lead alone (qwen3:1.7b) with the 3-model pool.

passed not counted, failed not counted, skipped not counted; duration 399.0 s.

## Failures and analysis

No product faults. Couldn't results are model quality on a CPU box: no model got the code task, the swarm did not beat the lead alone on these two tasks.

## Verdict: pass

Benchmark ran end to end, pool stayed warm with no reloads, every task has a could/couldn't verdict.

## How to reproduce

POST /api/bench/start {confirm_gpu:true,target:3,num_ctx:16384,task_timeout_s:600}; GET /api/bench.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/router9.json`: test project as it was given to the test
- `results/bench2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_080039Z_router9-bench_b170001`
