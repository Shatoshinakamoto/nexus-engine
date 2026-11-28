# 2026-11-28_134857Z_w4-benchmarks_3534a17 — Runtime vs proxy HTTP benchmark, native q8_0 vs q4_0, conformance with a real model

- **Date (UTC) / duration:** 2026-11-28T13:48:57Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** 3534a176552db75ff696193fcfe923031f14b03f / claude/project-thread-lxmm9h
- **Area / components under test:** w4-benchmarks (eval test)
- **Machine:** cloud container

## What was tested and why

scripts/benchmark-http.py (runtime directly vs proxy in front of it), benchmark-native.py (two quantisations), conformance-suite.py --model.

## How it was run

python3 -I tests/e2e/real_w4/run_benchmarks.py --out <dir>; 16 tokens, 1 warmup, 3 repetitions, prompt 'The capital of France is'

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

HTTP median wall 1.36 s direct vs 19.5 s through the proxy (the proxy packs 562 tokens around a 2-token message; CPU prefill). Native decode median 14.2 tok/s q8_0, 6.7 tok/s q4_0 (q4_0 slower), ttft 328 ms vs 668 ms. Conformance: live checks pass for text-generation, chat, tool-use (200 plus content only), embeddings, rerank; response_format refused with a named reason; reasoning, code, fill-in-middle stay blocked.

passed 3, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

measurements recorded; not a pass/fail gate

## How to reproduce

run_benchmarks.py

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hardware.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/bench/benchmark-http.log`: result file
- `results/bench/benchmark-native.log`: result file
- `results/bench/conformance-suite.log`: result file
- `results/bench/conformance.md`: result file
- `results/bench/hardware.json`: result file
- `results/bench/http.json`: result file
- `results/bench/native.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_134857Z_w4-benchmarks_3534a17`
