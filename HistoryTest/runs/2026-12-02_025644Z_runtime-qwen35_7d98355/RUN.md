# 2026-12-02_025644Z_runtime-qwen35_7d98355 — Qwen3.5 0.8B after the thinking-aware chat check

- **Date (UTC) / duration:** 2026-12-02T02:56:44Z / 56.1 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3 Qwen3.5)
- **Commit / branch / PR:** 7d98355c6eb0de0651ef9a168e593b9a9d6f134b (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-qwen35 (integration test)
- **Machine:** cloud container

## What was tested and why

The qwen35_native chat check now allows a <think> block (1024-token budget, answer read after </think>), after the 35B PC run ran out of its 24-token budget inside the thinking block. Rerun on the 0.8B model to show the check still passes for a model that answers directly.

## How it was run

Qwen3.5-0.8B Q8_0 (ggml-org), cloud 4 vCPU, greedy.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 56.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7d98355c6eb0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_025644Z_runtime-qwen35_7d98355`
