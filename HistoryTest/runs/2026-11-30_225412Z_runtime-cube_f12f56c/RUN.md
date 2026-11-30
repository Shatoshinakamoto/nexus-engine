# 2026-11-30_225412Z_runtime-cube_f12f56c — RCR-2 benchmark: serial vs batched vs sliced pipeline, Qwen 2.5 0.5B q8, 4-core cloud

- **Date (UTC) / duration:** 2026-11-30T22:54:12Z / 207.8 s
- **Requested by / task or thread:** thread: Plan Rubik's Cube runtime for all models
- **Commit / branch / PR:** f12f56cf67c9a18c05be2017c3445e2477d89d36 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** cloud container

## What was tested and why

Does running the model as a Rubik's Cube depth ring (layer slices, one worker thread per slice, sessions circulating in tiles) beat today's batched pass on a real model? Greedy decode, 4/8/16 sessions x 16 tokens after an 8-token prompt; outputs must match across modes (ids_sha256).

## How it was run

Model: Ollama registry qwen2.5:0.5b GGUF (blob sha256 c5396e06...0515) compiled with nexus-ollama compile --policy q8_0. cargo build --release -p nexus-runtime --example cube_bench; benchmarks/cube_bench_matrix.sh MODEL. Cloud container, 4 vCPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 207.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

benchmarks/cube_bench_matrix.sh /path/qwen2.5-0.5b-q8.nexus

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225412Z_runtime-cube_f12f56c`
