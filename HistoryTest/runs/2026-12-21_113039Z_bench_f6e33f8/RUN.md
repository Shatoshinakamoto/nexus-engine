# 2026-12-21_113039Z_bench_f6e33f8 — NBS-4/12 adapters real gate on the native runtime (3 items each)

- **Date (UTC) / duration:** 2026-12-21T11:30:39Z / 127.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f6e33f8c / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Benchmark adapters end to end: pinned fetch, items, signed pack (+PQ), run against native nexus-runtime serve (Qwen2.5-0.5B-Instruct Q4_K_M), sign-result --pq, tampered pack refused before any model call, verify --require-pq, score (N1 per adapter), usage facts in score and Markdown block

## How it was run

env NBS_ENDPOINT=http://127.0.0.1:11520 NBS_MODEL=qwen2.5-0.5b-instruct-q4_k_m NBS_MODEL_FILE=<models>/qwen2.5-0.5b-instruct-q4_k_m.gguf NBS_LIMIT=3 bash scripts/real/nbs_adapters_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0 (tests); exit code 0; duration 127.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

build nexus-runtime --release, serve the model on 127.0.0.1:11520, then the command above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_113039Z_bench_f6e33f8`
