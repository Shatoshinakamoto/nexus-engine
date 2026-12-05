# 2026-11-28_134857Z_w4-benchmarks_3534a17 - Runtime vs proxy HTTP benchmark, native q8_0 vs q4_0, conformance with a real model

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T13:48:57Z
- **Machine:** cloud container
- **Commit / branch:** 3534a176552db75ff696193fcfe923031f14b03f / claude/project-thread-lxmm9h
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_134857Z_w4-benchmarks_3534a17](../../runs/2026-11-28_134857Z_w4-benchmarks_3534a17/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

HTTP median wall 1.36 s direct vs 19.5 s through the proxy (the proxy packs 562 tokens around a 2-token message; CPU prefill). Native decode median 14.2 tok/s q8_0, 6.7 tok/s q4_0 (q4_0 slower), ttft 328 ms vs 668 ms. Conformance: live checks pass for text-generation, chat, tool-use (200 plus content only), embeddings, rerank; response_format refused with a named reason; reasoning, code, fill-in-middle stay blocked.

passed 3, failed 0, skipped not counted.

## What was measured and why

scripts/benchmark-http.py (runtime directly vs proxy in front of it), benchmark-native.py (two quantisations), conformance-suite.py --model.

## Setup

python3 -I tests/e2e/real_w4/run_benchmarks.py --out <dir>; 16 tokens, 1 warmup, 3 repetitions, prompt 'The capital of France is'

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **cpu:** Intel Xeon 2.30GHz 4 cores 16 GB, no GPU
- **model:** HuggingFaceTB/SmolLM2-135M-Instruct@12fd25f773 (q8_0, q4_0)
- **mcp-servers:** @modelcontextprotocol/server-filesystem 1.0.0, server-memory 1.0.0 (npm, --ignore-scripts)

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 14.2 | tok/s | RUN.md | ...the proxy (the proxy packs 562 tokens around a 2-token message; CPU prefill). Native decode median 14.2 tok/s q8_0, 6.7 tok/s q4_0 (q4_0 slower), ttft 328 ms vs 668 ms. Conformance: live checks pas |
| tokens_per_s | 6.7 | tok/s | RUN.md | ...roxy packs 562 tokens around a 2-token message; CPU prefill). Native decode median 14.2 tok/s q8_0, 6.7 tok/s q4_0 (q4_0 slower), ttft 328 ms vs 668 ms. Conformance: live checks pass for text-gener |
| time_to_first_token | 328 | ms | RUN.md | ...2-token message; CPU prefill). Native decode median 14.2 tok/s q8_0, 6.7 tok/s q4_0 (q4_0 slower), ttft 328 ms vs 668 ms. Conformance: live checks pass for text-generation, chat, tool-use (200 plus |
| tokens_per_sec | 16.2 |  | results/bench/native.json | models[0].warmups[0].measurement.tokens_per_sec |
| ttft_ms | 269.6 |  | results/bench/native.json | models[0].warmups[0].measurement.ttft_ms |
| tokens_per_sec | 16.1 |  | results/bench/native.json | models[0].trials[0].measurement.tokens_per_sec |
| ttft_ms | 280.4 |  | results/bench/native.json | models[0].trials[0].measurement.ttft_ms |
| tokens_per_sec | 14.2 |  | results/bench/native.json | models[0].trials[1].measurement.tokens_per_sec |
| ttft_ms | 327.6 |  | results/bench/native.json | models[0].trials[1].measurement.ttft_ms |
| tokens_per_sec | 13.9 |  | results/bench/native.json | models[0].trials[2].measurement.tokens_per_sec |
| ttft_ms | 328.5 |  | results/bench/native.json | models[0].trials[2].measurement.ttft_ms |
| median_tokens_per_second | 14.2 |  | results/bench/native.json | models[0].summary.median_tokens_per_second |
| min_tokens_per_second | 13.9 |  | results/bench/native.json | models[0].summary.min_tokens_per_second |
| max_tokens_per_second | 16.1 |  | results/bench/native.json | models[0].summary.max_tokens_per_second |
| median_ttft_ms | 327.6 |  | results/bench/native.json | models[0].summary.median_ttft_ms |
| tokens_per_sec | 6.49 |  | results/bench/native.json | models[1].warmups[0].measurement.tokens_per_sec |
| ttft_ms | 655.9 |  | results/bench/native.json | models[1].warmups[0].measurement.ttft_ms |
| tokens_per_sec | 6.62 |  | results/bench/native.json | models[1].trials[0].measurement.tokens_per_sec |
| ttft_ms | 659.3 |  | results/bench/native.json | models[1].trials[0].measurement.ttft_ms |
| tokens_per_sec | 6.88 |  | results/bench/native.json | models[1].trials[1].measurement.tokens_per_sec |
| ttft_ms | 668.0 |  | results/bench/native.json | models[1].trials[1].measurement.ttft_ms |
| tokens_per_sec | 6.69 |  | results/bench/native.json | models[1].trials[2].measurement.tokens_per_sec |
| ttft_ms | 701.5 |  | results/bench/native.json | models[1].trials[2].measurement.ttft_ms |
| median_tokens_per_second | 6.69 |  | results/bench/native.json | models[1].summary.median_tokens_per_second |
| min_tokens_per_second | 6.62 |  | results/bench/native.json | models[1].summary.min_tokens_per_second |
| max_tokens_per_second | 6.88 |  | results/bench/native.json | models[1].summary.max_tokens_per_second |
| median_ttft_ms | 668.0 |  | results/bench/native.json | models[1].summary.median_ttft_ms |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2328 | `2e8ce97e04f7bd2c` |
| `run/artifacts/hardware.json` | 175 | `5b5fcfe82e3060b7` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 325 | `662894e987f2d9be` |
| `run/results/bench/benchmark-http.log` | 270 | `fe75d586aa9a7131` |
| `run/results/bench/benchmark-native.log` | 293 | `7358387b94944838` |
| `run/results/bench/conformance-suite.log` | 3367 | `41c5908e1b61af24` |
| `run/results/bench/conformance.md` | 3351 | `11e4ac53f82e5731` |
| `run/results/bench/hardware.json` | 175 | `5b5fcfe82e3060b7` |
| `run/results/bench/http.json` | 8678 | `9db4e9aba2c8cb1e` |
| `run/results/bench/native.json` | 18339 | `0029802c0eb13bc0` |
| `run/results/summary.txt` | 299 | `ba4f8bb1e9c3cf5e` |

## How to reproduce

run_benchmarks.py

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_134857Z_w4-benchmarks_3534a17`
