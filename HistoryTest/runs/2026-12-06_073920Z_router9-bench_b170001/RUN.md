# 2026-12-06_073920Z_router9-bench_b170001 — Setup benchmark run 1 (pre-fix build): found keep_alive and swarm-lead bugs

- **Date (UTC) / duration:** 2026-12-06T07:39:20Z / 624.0 s
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** b170001f901724216928ba900a9269d18e48cc72 / not recorded
- **Area / components under test:** router9-bench (bench test)
- **Machine:** cloud container

## What was tested and why

First real run of the 9router setup benchmark on 5 local Ollama models: per-model tasks, warm pool test, lead vs swarm vs smallest.

## How it was run

CPU-only cloud box, 4 vCPU, 15 GiB, Ollama 0.40.21, OLLAMA_MAX_LOADED_MODELS=3; models qwen2.5:0.5b, qwen3:0.6b, llama3.2:1b, qwen3:1.7b, llama3.2:3b; target 3, num_ctx 8192. Binary built from an earlier uncommitted state of the tree that became b170001f901724216928ba900a9269d18e48cc72.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Per model passed/6: qwen2.5:0.5b 4, qwen3:0.6b 4, llama3.2:1b 3, qwen3:1.7b 5, llama3.2:3b 4. Pool plan llama3.2:3b lead + qwen3:1.7b + qwen3:0.6b (7.4 of 10.0 GiB); all loaded and stayed loaded but every pool answer errored.

passed not counted, failed not counted, skipped not counted; duration 624.0 s.

## Failures and analysis

Product bugs: (1) pool keep_alive '-1' sent as a string, Ollama 400 'missing unit in duration'; fixed by sending integers as JSON numbers. (2) Pool test said 'could' although answers errored; verdict now also needs every member to answer. (3) Swarm lead llama3.2:3b hit token-repeat 500 and wrote the delegate call as JSON text; lead now chosen by bench score + tool use, helpers get the user's text so the lead keeps tasks short.

## Verdict: fail

Run found real bugs; all fixed before commit and rerun in the router9-bench run that follows.

## How to reproduce

POST /api/bench/start {confirm_gpu:true,target:3,num_ctx:8192} on nexus-router9 with the models above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/bench1.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_073920Z_router9-bench_b170001`
