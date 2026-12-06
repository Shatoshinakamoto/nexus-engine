# 2026-12-06_074610Z_runtime-latency_c6d322a — LAT latency audit: main vs LAT-1..6 vs fat LTO on SmolLM2 135M and Qwen2.5 0.5B (cloud)

- **Date (UTC) / duration:** 2026-12-06T07:46:10Z / not recorded
- **Requested by / task or thread:** thread: Find latency improvements across source code
- **Commit / branch / PR:** c6d322a9 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Before/after latency of the LAT-1..6 exact fast paths (spinning pool, head-split + AVX2 attention, top-k select, batched K/V sharding, BPE ranks) and of a fat-LTO/codegen-units=1 release build. Rows: tokenizer on 25 KB, prefill at ~64/512/1,579 tokens, greedy decode short and ~1,579-token context, sampled decode (T=0.8, top-k 40), pool dispatch cost.

## How it was run

examples/latency_lab.rs, 3 reps, median, cloud box 4 vCPU Xeon 2.1 GHz, Linux. base = origin/main 6318e3e1 (git worktree, same harness file), new = c6d322a9 working tree, lto = new with CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1. Models from scripts/real/fetch_models.py: qwen2.5-0.5b-instruct-gguf (q8_0), smollm2-135m-instruct-gguf (Q8_0). Runs sequential, no compile running.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Identical generated token ids on every row and identical tokenizer id hashes (main vs LAT vs LTO). SmolLM2 135M: decode short 34.7->55.0 tok/s (1.58x), long-context 17.3->40.0 (2.31x), sampled 28.8->59.8 (2.08x), prefill 1,578 tokens 18.4->8.5 s (2.17x). Qwen2.5 0.5B: prefill 1,579 tokens 26.9->17.6 s (1.53x), long-context decode 11.4->16.9 (1.49x), sampled 13.7->16.9 (1.24x), short decode 16.4->17.8 (1.08x). Pool dispatch 47-95 us (rayon) -> 1.2-2.4 us (spin). Fat LTO: 0.90x-1.10x, within noise, not adopted (LAT-7). Earlier runs the same day: SmolLM2 short decode 35.2->78.5 (2.23x) - the cloud box is noisy for short decode.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None. Short-decode numbers vary run to run by up to ~30% on this shared box; long-context, sampled and prefill gains repeat.

## Verdict: pass

Every row produced the same tokens and the speed-ups repeat across runs.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf smollm2-135m-instruct-gguf; build the example for each tree; run ev/final.sh; python3 cmp.py A.json B.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cmp.py`: other evidence
- `artifacts/final.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/final-base-SmolLM2-135M-Instruct-Q8_0.err`: log of the run
- `logs/logs/final-base-qwen2.5-0.5b-instruct-q8_0.err`: log of the run
- `logs/logs/final-lto-SmolLM2-135M-Instruct-Q8_0.err`: log of the run
- `logs/logs/final-lto-qwen2.5-0.5b-instruct-q8_0.err`: log of the run
- `logs/logs/final-new-SmolLM2-135M-Instruct-Q8_0.err`: log of the run
- `logs/logs/final-new-qwen2.5-0.5b-instruct-q8_0.err`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/base-smol.json`: result file
- `results/results/early-base-qwen.json`: result file
- `results/results/early-lat-spin-qwen.json`: result file
- `results/results/final-base-SmolLM2-135M-Instruct-Q8_0.json`: result file
- `results/results/final-base-pool.json`: result file
- `results/results/final-base-qwen2.5-0.5b-instruct-q8_0.json`: result file
- `results/results/final-lto-SmolLM2-135M-Instruct-Q8_0.json`: result file
- `results/results/final-lto-pool.json`: result file
- `results/results/final-lto-qwen2.5-0.5b-instruct-q8_0.json`: result file
- `results/results/final-new-SmolLM2-135M-Instruct-Q8_0.json`: result file
- `results/results/final-new-pool.json`: result file
- `results/results/final-new-qwen2.5-0.5b-instruct-q8_0.json`: result file
- `results/results/new-rayon-smol.json`: result file
- `results/results/new-spin-smol.json`: result file
- `results/results/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_074610Z_runtime-latency_c6d322a`
