# 2026-12-07_205445Z_runtime-latency_d4791e0-2 — LAT-13 cost of scalar exp in attention softmax (not built: gain too small for a lossy switch)

- **Date (UTC) / duration:** 2026-12-07T20:54:45Z / not recorded
- **Requested by / task or thread:** latency audit LAT-13
- **Commit / branch / PR:** d4791e0d / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

LAT-13 asks for opt-in lossy speed-ups. f16 KV already exists (RTM-8, NEXUS_KV_DTYPE=f16). Is a vectorised (lossy) exp in softmax worth building?

## How it was run

Micro-benchmark exp_cost.rs (rustc -O): f32::exp over 14 heads x 4096 keys x 24 layers, the softmax work of one Qwen2.5-0.5B decode token at 4k context; 2 runs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1.9-3.8 ns per exp, 2.6-5.2 ms per token at 4k context on one thread. Attention is already split by head across the pool (LAT-1), so per-token wall cost is about a quarter of that on 4 threads, roughly 1-2 % of a 4k-context token, and well under 1 % at chat lengths.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Below the bar for a lossy opt-in switch (owner rule: ship measured winners; lossy stays opt-in). Not built.

## How to reproduce

Check out commit `d4791e0d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/exp_cost.rs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/exp.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205445Z_runtime-latency_d4791e0-2`
