# 2026-12-06_074610Z_runtime-latency_c6d322a - LAT latency audit: main vs LAT-1..6 vs fat LTO on SmolLM2 135M and Qwen2.5 0.5B (cloud)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-06T07:46:10Z
- **Machine:** cloud container
- **Commit / branch:** c6d322a9 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_074610Z_runtime-latency_c6d322a](../../runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md)
- **Entry made:** 2026-12-06T07:46:24Z by `scripts/bench_archive.py add`

## Summary in plain words

Identical generated token ids on every row and identical tokenizer id hashes (main vs LAT vs LTO). SmolLM2 135M: decode short 34.7->55.0 tok/s (1.58x), long-context 17.3->40.0 (2.31x), sampled 28.8->59.8 (2.08x), prefill 1,578 tokens 18.4->8.5 s (2.17x). Qwen2.5 0.5B: prefill 1,579 tokens 26.9->17.6 s (1.53x), long-context decode 11.4->16.9 (1.49x), sampled 13.7->16.9 (1.24x), short decode 16.4->17.8 (1.08x). Pool dispatch 47-95 us (rayon) -> 1.2-2.4 us (spin). Fat LTO: 0.90x-1.10x, within noise, not adopted (LAT-7). Earlier runs the same day: SmolLM2 short decode 35.2->78.5 (2.23x) - the cloud box is noisy for short decode.

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Before/after latency of the LAT-1..6 exact fast paths (spinning pool, head-split + AVX2 attention, top-k select, batched K/V sharding, BPE ranks) and of a fat-LTO/codegen-units=1 release build. Rows: tokenizer on 25 KB, prefill at ~64/512/1,579 tokens, greedy decode short and ~1,579-token context, sampled decode (T=0.8, top-k 40), pool dispatch cost.

## Setup

examples/latency_lab.rs, 3 reps, median, cloud box 4 vCPU Xeon 2.1 GHz, Linux. base = origin/main 6318e3e1 (git worktree, same harness file), new = c6d322a9 working tree, lto = new with CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1. Models from scripts/real/fetch_models.py: qwen2.5-0.5b-instruct-gguf (q8_0), smollm2-135m-instruct-gguf (Q8_0). Runs sequential, no compile running.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **cpu:** Intel Xeon 2.1 GHz, 4 vCPU, AVX2
- **rust:** 1.97.0
- **qwen2.5-0.5b-instruct-q8_0.gguf:** 675710816 bytes, pinned in scripts/real/models.lock.json
- **SmolLM2-135M-Instruct-Q8_0.gguf:** 144811360 bytes, pinned in scripts/real/models.lock.json

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| Qwen2.5 0.5B Q8_0 prefill 1579 tok (LAT + fat LTO) | 17825.8 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 515 tok (LAT + fat LTO) | 5503.5 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 67 tok (LAT + fat LTO) | 675.6 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 sampled (LAT + fat LTO) | 16.6 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 decode_long (LAT + fat LTO) | 17.3 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 decode_short (LAT + fat LTO) | 17.4 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 1579 tok (LAT c6d322a9) | 17634.0 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 515 tok (LAT c6d322a9) | 5387.3 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 67 tok (LAT c6d322a9) | 670.3 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 sampled (LAT c6d322a9) | 16.9 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 decode_long (LAT c6d322a9) | 16.9 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 decode_short (LAT c6d322a9) | 17.8 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 1579 tok (main 6318e3e1) | 26918.4 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 515 tok (main 6318e3e1) | 6320.8 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 prefill 67 tok (main 6318e3e1) | 825.9 | ms | metrics file | time to first token, median of 3 |
| Qwen2.5 0.5B Q8_0 sampled (main 6318e3e1) | 13.7 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 decode_long (main 6318e3e1) | 11.4 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| Qwen2.5 0.5B Q8_0 decode_short (main 6318e3e1) | 16.4 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 prefill 1578 tok (LAT + fat LTO) | 8412.3 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 prefill 534 tok (LAT + fat LTO) | 2329.1 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 prefill 70 tok (LAT + fat LTO) | 232.8 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 sampled (LAT + fat LTO) | 53.8 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 decode_long (LAT + fat LTO) | 36.8 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 decode_short (LAT + fat LTO) | 60.3 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 prefill 1578 tok (LAT c6d322a9) | 8462.9 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 prefill 534 tok (LAT c6d322a9) | 2388.2 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 prefill 70 tok (LAT c6d322a9) | 227.4 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 sampled (LAT c6d322a9) | 59.8 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 decode_long (LAT c6d322a9) | 40 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 decode_short (LAT c6d322a9) | 55 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 prefill 1578 tok (main 6318e3e1) | 18357.7 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 prefill 534 tok (main 6318e3e1) | 3670.1 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 prefill 70 tok (main 6318e3e1) | 392.2 | ms | metrics file | time to first token, median of 3 |
| SmolLM2 135M Q8_0 sampled (main 6318e3e1) | 28.8 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 decode_long (main 6318e3e1) | 17.3 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| SmolLM2 135M Q8_0 decode_short (main 6318e3e1) | 34.7 | tok/s | metrics file | cloud 4 vCPU, median of 3 |
| tokens_per_s | 55 | tok/s | RUN.md | ...every row and identical tokenizer id hashes (main vs LAT vs LTO). SmolLM2 135M: decode short 34.7->55.0 tok/s (1.58x), long-context 17.3->40.0 (2.31x), sampled 28.8->59.8 (2.08x), prefill 1,578 tok |
| ttft_ms | 388.7 |  | results/results/base-smol.json | prefill[0].ttft_ms |
| ttft_ms | 3611.7 |  | results/results/base-smol.json | prefill[1].ttft_ms |
| ttft_ms | 18619.2 |  | results/results/base-smol.json | prefill[2].ttft_ms |
| ttft_ms | 688.7 |  | results/results/early-base-qwen.json | prefill[0].ttft_ms |
| ttft_ms | 6182.3 |  | results/results/early-base-qwen.json | prefill[1].ttft_ms |
| ttft_ms | 26556.1 |  | results/results/early-base-qwen.json | prefill[2].ttft_ms |
| ttft_ms | 632.9 |  | results/results/early-lat-spin-qwen.json | prefill[0].ttft_ms |
| ttft_ms | 5171.4 |  | results/results/early-lat-spin-qwen.json | prefill[1].ttft_ms |
| ttft_ms | 17092.7 |  | results/results/early-lat-spin-qwen.json | prefill[2].ttft_ms |
| ttft_ms | 392.2 |  | results/results/final-base-SmolLM2-135M-Instruct-Q8_0.json | prefill[0].ttft_ms |
| ttft_ms | 3670.1 |  | results/results/final-base-SmolLM2-135M-Instruct-Q8_0.json | prefill[1].ttft_ms |
| ttft_ms | 18357.7 |  | results/results/final-base-SmolLM2-135M-Instruct-Q8_0.json | prefill[2].ttft_ms |
| ttft_ms | 825.9 |  | results/results/final-base-qwen2.5-0.5b-instruct-q8_0.json | prefill[0].ttft_ms |
| ttft_ms | 6320.8 |  | results/results/final-base-qwen2.5-0.5b-instruct-q8_0.json | prefill[1].ttft_ms |
| ttft_ms | 26918.4 |  | results/results/final-base-qwen2.5-0.5b-instruct-q8_0.json | prefill[2].ttft_ms |
| ttft_ms | 232.8 |  | results/results/final-lto-SmolLM2-135M-Instruct-Q8_0.json | prefill[0].ttft_ms |
| ttft_ms | 2329.0 |  | results/results/final-lto-SmolLM2-135M-Instruct-Q8_0.json | prefill[1].ttft_ms |
| ttft_ms | 8412.3 |  | results/results/final-lto-SmolLM2-135M-Instruct-Q8_0.json | prefill[2].ttft_ms |
| ttft_ms | 675.6 |  | results/results/final-lto-qwen2.5-0.5b-instruct-q8_0.json | prefill[0].ttft_ms |
| ttft_ms | 5503.5 |  | results/results/final-lto-qwen2.5-0.5b-instruct-q8_0.json | prefill[1].ttft_ms |
| ttft_ms | 17825.8 |  | results/results/final-lto-qwen2.5-0.5b-instruct-q8_0.json | prefill[2].ttft_ms |
| ttft_ms | 227.4 |  | results/results/final-new-SmolLM2-135M-Instruct-Q8_0.json | prefill[0].ttft_ms |
| ttft_ms | 2388.2 |  | results/results/final-new-SmolLM2-135M-Instruct-Q8_0.json | prefill[1].ttft_ms |
| ttft_ms | 8462.9 |  | results/results/final-new-SmolLM2-135M-Instruct-Q8_0.json | prefill[2].ttft_ms |
| ttft_ms | 670.3 |  | results/results/final-new-qwen2.5-0.5b-instruct-q8_0.json | prefill[0].ttft_ms |
| ttft_ms | 5387.3 |  | results/results/final-new-qwen2.5-0.5b-instruct-q8_0.json | prefill[1].ttft_ms |
| ttft_ms | 17634.0 |  | results/results/final-new-qwen2.5-0.5b-instruct-q8_0.json | prefill[2].ttft_ms |
| ttft_ms | 259.6 |  | results/results/new-rayon-smol.json | prefill[0].ttft_ms |
| ttft_ms | 2810.2 |  | results/results/new-rayon-smol.json | prefill[1].ttft_ms |
| ttft_ms | 12361.6 |  | results/results/new-rayon-smol.json | prefill[2].ttft_ms |
| ttft_ms | 219.1 |  | results/results/new-spin-smol.json | prefill[0].ttft_ms |
| ttft_ms | 2255.5 |  | results/results/new-spin-smol.json | prefill[1].ttft_ms |
| ttft_ms | 7578.1 |  | results/results/new-spin-smol.json | prefill[2].ttft_ms |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** Not measured: the cloud box exposes no energy counters. The spin pool keeps idle workers polling up to 2 ms after each job (NEXUS_POOL_SPIN_US).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

### Analysis given when the entry was made

Exact latency fast paths (LAT-1..6). The rayon pool cost 47-95 us per dispatch; the spin pool 1-2 us. Small models gain most (SmolLM2 135M decode 1.6-2.3x), long prompts and long contexts gain most on Qwen2.5 0.5B (1.5x) because attention now runs on all cores with an exact AVX2 kernel. Short decode on the 0.5B model is still bound by the Q8_0 matvec kernel (RTM-5/6 territory). Fat LTO gave no repeatable gain.

## Failures and caveats

None. Short-decode numbers vary run to run by up to ~30% on this shared box; long-context, sampled and prefill gains repeat.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 4382 | `a5d0df8d885a4906` |
| `run/artifacts/cmp.py` | 523 | `1545e9c0b569156b` |
| `run/artifacts/final.sh` | 554 | `74296f80cc006e6e` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 347 | `45feb04fa4cba6ba` |
| `run/logs/logs/final-base-SmolLM2-135M-Instruct-Q8_0.err` | 141 | `b33f780fb1bed2fe` |
| `run/logs/logs/final-base-qwen2.5-0.5b-instruct-q8_0.err` | 141 | `df7664548c5424df` |
| `run/logs/logs/final-lto-SmolLM2-135M-Instruct-Q8_0.err` | 141 | `b33f780fb1bed2fe` |
| `run/logs/logs/final-lto-qwen2.5-0.5b-instruct-q8_0.err` | 141 | `df7664548c5424df` |
| `run/logs/logs/final-new-SmolLM2-135M-Instruct-Q8_0.err` | 141 | `b33f780fb1bed2fe` |
| `run/logs/logs/final-new-qwen2.5-0.5b-instruct-q8_0.err` | 141 | `df7664548c5424df` |
| `run/results/results/base-smol.json` | 1598 | `2e4f1b42989becb1` |
| `run/results/results/early-base-qwen.json` | 1676 | `ddbd1bcbd7492033` |
| `run/results/results/early-lat-spin-qwen.json` | 1622 | `b15bb9d9b39c80ef` |
| `run/results/results/final-base-SmolLM2-135M-Instruct-Q8_0.json` | 1629 | `cff930da810dff41` |
| `run/results/results/final-base-pool.json` | 417 | `943d7545e7cfe918` |
| `run/results/results/final-base-qwen2.5-0.5b-instruct-q8_0.json` | 1642 | `c4030a409fb9ab22` |
| `run/results/results/final-lto-SmolLM2-135M-Instruct-Q8_0.json` | 1611 | `4c1b2d60ae15f8c8` |
| `run/results/results/final-lto-pool.json` | 417 | `5dc4ac89ba7a1690` |
| `run/results/results/final-lto-qwen2.5-0.5b-instruct-q8_0.json` | 1649 | `174abb9440f4b436` |
| `run/results/results/final-new-SmolLM2-135M-Instruct-Q8_0.json` | 1620 | `bdeedb554e94bdba` |
| `run/results/results/final-new-pool.json` | 416 | `6595abae216ff32a` |
| `run/results/results/final-new-qwen2.5-0.5b-instruct-q8_0.json` | 1661 | `211643f74cc236a2` |
| `run/results/results/new-rayon-smol.json` | 1594 | `22a3fdb22c633dec` |
| `run/results/results/new-spin-smol.json` | 1597 | `7698a49fabb91d47` |
| `run/results/results/summary.txt` | 1078 | `3859d13ba65089d0` |
| `run/results/summary.txt` | 320 | `75a5eb2943345d64` |

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf smollm2-135m-instruct-gguf; build the example for each tree; run ev/final.sh; python3 cmp.py A.json B.json

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_074610Z_runtime-latency_c6d322a`
