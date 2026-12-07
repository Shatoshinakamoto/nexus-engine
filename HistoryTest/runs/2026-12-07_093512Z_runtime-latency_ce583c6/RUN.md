# 2026-12-07_093512Z_runtime-latency_ce583c6 — LC-71 x86-64-v3 build vs normal release build, interleaved A/B (rejected)

- **Date (UTC) / duration:** 2026-12-07T09:35:12Z / not recorded
- **Requested by / task or thread:** latency audit LC-71
- **Commit / branch / PR:** ce583c67 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Does building the runtime with -Ctarget-cpu=x86-64-v3 (AVX2/FMA baseline) speed up decode or prefill? Hot kernels already pick AVX2 at runtime.

## How it was run

Two builds of examples/latency_lab from the same commit (normal, and RUSTFLAGS=-Ctarget-cpu=x86-64-v3). 3 interleaved rounds per model: LAT_ONLY=decode (5 reps) and LAT_ONLY=prefill LAT_TOKENS=1024, SmolLM2-135M and Qwen2.5-0.5B Q8_0. Cloud 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Median of 3 rounds, normal -> v3: SmolLM2 decode 79.2 -> 75.5 tok/s; SmolLM2 prefill 4940 -> 4257 ms; Qwen decode 24.7 -> 25.9 tok/s; Qwen prefill 13380 -> 14163 ms. Directions disagree between models and all differences sit inside round-to-round spread. Token ids identical (6568585860019fda, e6f69d7cde8572e3).

passed 24, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No consistent gain; a v3-only build would also drop CPUs without AVX2. Not adopted.

## How to reproduce

CARGO_TARGET_DIR=/tmp/tgt-v3 RUSTFLAGS=-Ctarget-cpu=x86-64-v3 cargo build --release -p nexus-runtime --example latency_lab; then run the v3_ab.sh artifact

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/v3_ab.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_093512Z_runtime-latency_ce583c6`
