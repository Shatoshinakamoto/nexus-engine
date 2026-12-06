# 2026-12-06_080904Z_runtime-latency_fc5528c - LAT-12: latency_lab on the owner's PC, base 6318e3e1 vs main fc5528c6 (spin pool) vs main with rayon, SmolLM2 135M and Q

- **Category:** token-speed
- **Date (UTC):** 2026-12-06T08:09:04Z
- **Machine:** user PC (Windows)
- **Commit / branch:** fc5528c6 / claude/project-thread-dv1a3z
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_080904Z_runtime-latency_fc5528c](../../runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md)
- **Entry made:** 2026-12-06T09:39:53Z by `scripts/bench_archive.py add`

## Summary in plain words

Identical token ids on every row and identical tokenizer hashes across base, new and rayon. SmolLM2: decode short 103.6 -> 158.7 tok/s, long 37.1 -> 80.3, sampled 85.2 -> 136.2, prefill 1,578 tok 13.95 -> 3.74 s. Qwen 0.5B: decode short 38.6 -> 52.1, long 24.9 -> 43.1, sampled 30.8 -> 48.3, prefill 1,579 tok 15.99 -> 6.99 s. Rayon sits between. Pool dispatch 9.5/35.4/42.5 us -> 2.3/1.5/1.9 us (0/20/200 us gaps). Lib tests: 916 + 52 passed, 0 failed.

passed 968, failed 0, skipped 5.

## What was measured and why

Windows confirmation of the LAT-1..6 fast paths (spinning pool, head-split and AVX2 attention, top-k sampler, BPE ranks): latency and identical tokens on the owner's PC, plus the runtime and kernel lib tests.

## Setup

examples/latency_lab.rs from fc5528c6 in both trees (base copy calls body() instead of matvec_pool::install_for_lab). Release builds in separate target dirs, then sequential runs, 3 reps, medians: base, new, new with NEXUS_MATVEC_POOL=rayon; LAT_ONLY=pool for base and new. Models from scripts/real/fetch_models.py (SmolLM2-135M-Instruct-Q8_0, qwen2.5-0.5b-instruct-q8_0). CPU only, no GPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **cpu:** AMD Ryzen 9 5900X, 12 cores / 24 threads
- **ram:** 96 GB
- **os:** Windows 11 Pro
- **rustc:** 1.99.1 (58cf8f9c3 2026-10-13)

### Commands

```
cargo build --release -p nexus-runtime --example latency_lab (CARGO_TARGET_DIR per tree); lat12_run.ps1; cargo test --release -p nexus-runtime -p nexus-ternary-kernels --lib
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| Pool dispatch, 200us gap, base/new | 1.86 | us (base 42.5) | metrics file | PC |
| Qwen2.5 0.5B prefill 1579 tok base/new | 6995 | ms (base 15986) | metrics file | PC |
| Qwen2.5 0.5B decode_short base/new | 52.1 | tok/s (base 38.6) | metrics file | PC |
| SmolLM2 prefill 1578 tok base/new | 3740 | ms (base 13952) | metrics file | PC |
| SmolLM2 135M decode_short base/new | 158.7 | tok/s (base 103.6) | metrics file | PC Ryzen 9 5900X, Windows 11 |
| tokens_per_s | 158.7 | tok/s | RUN.md | ...every row and identical tokenizer hashes across base, new and rayon. SmolLM2: decode short 103.6 -> 158.7 tok/s, long 37.1 -> 80.3, sampled 85.2 -> 136.2, prefill 1,578 tok 13.95 -> 3.74 s. Qwen 0. |
| ttft_ms | 350.3 |  | results/base-qwen2.5-0.5b.json | prefill[0].ttft_ms |
| ttft_ms | 3305.8 |  | results/base-qwen2.5-0.5b.json | prefill[1].ttft_ms |
| ttft_ms | 15986.2 |  | results/base-qwen2.5-0.5b.json | prefill[2].ttft_ms |
| ttft_ms | 269.7 |  | results/base-smollm2-135m.json | prefill[0].ttft_ms |
| ttft_ms | 2723.2 |  | results/base-smollm2-135m.json | prefill[1].ttft_ms |
| ttft_ms | 13951.5 |  | results/base-smollm2-135m.json | prefill[2].ttft_ms |
| ttft_ms | 282.8 |  | results/new-qwen2.5-0.5b.json | prefill[0].ttft_ms |
| ttft_ms | 2272.8 |  | results/new-qwen2.5-0.5b.json | prefill[1].ttft_ms |
| ttft_ms | 6994.9 |  | results/new-qwen2.5-0.5b.json | prefill[2].ttft_ms |
| ttft_ms | 110.3 |  | results/new-smollm2-135m.json | prefill[0].ttft_ms |
| ttft_ms | 1089.1 |  | results/new-smollm2-135m.json | prefill[1].ttft_ms |
| ttft_ms | 3739.7 |  | results/new-smollm2-135m.json | prefill[2].ttft_ms |
| ttft_ms | 309.9 |  | results/newrayon-qwen2.5-0.5b.json | prefill[0].ttft_ms |
| ttft_ms | 2690.1 |  | results/newrayon-qwen2.5-0.5b.json | prefill[1].ttft_ms |
| ttft_ms | 8824.1 |  | results/newrayon-qwen2.5-0.5b.json | prefill[2].ttft_ms |
| ttft_ms | 138.8 |  | results/newrayon-smollm2-135m.json | prefill[0].ttft_ms |
| ttft_ms | 1342.0 |  | results/newrayon-smollm2-135m.json | prefill[1].ttft_ms |
| ttft_ms | 5572.4 |  | results/newrayon-smollm2-135m.json | prefill[2].ttft_ms |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** Not measured (no power meter in the run).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

### Analysis given when the entry was made

Round-1 latency fast paths on the owner's 12-core Windows PC: spin pool 1.35x-2.16x decode, 2.3x-3.7x long prefill vs main, identical tokens; rayon pool in between. Windows spin/park confirmed.

## Failures and caveats

None. The base SmolLM2 run overlapped with read-only source-audit agents (light file reads), so its numbers may be slightly low.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 3239 | `3f152b9b70952a98` |
| `run/artifacts/lat12_run.ps1` | 1392 | `5048387d3ee47c76` |
| `run/command.txt` | 174 | `4193d6f4f8c658a4` |
| `run/environment.md` | 231 | `be2410e41976f752` |
| `run/logs/base-smollm2-135m.err` | 142 | `cb64b6794b096dc3` |
| `run/logs/new-qwen2.5-0.5b.err` | 142 | `f1258bbc41a2fd7a` |
| `run/logs/tests-new.log` | 77236 | `dca07a739eb55ed7` |
| `run/results/base-pool.json` | 424 | `9b918a755c60cdbe` |
| `run/results/base-qwen2.5-0.5b.json` | 1648 | `b02362f87608cbef` |
| `run/results/base-smollm2-135m.json` | 1586 | `06db7ae02489a9ae` |
| `run/results/new-pool.json` | 429 | `743a9d8d695ec7cf` |
| `run/results/new-qwen2.5-0.5b.json` | 1680 | `01b1250cdfc13d6d` |
| `run/results/new-smollm2-135m.json` | 1571 | `54365ddf6c248c76` |
| `run/results/newrayon-qwen2.5-0.5b.json` | 1635 | `675ef61d89aeb89d` |
| `run/results/newrayon-smollm2-135m.json` | 1611 | `98dfbbfa6d7ad0c6` |
| `run/results/summary.txt` | 279 | `4351482b78a84258` |

## How to reproduce

python -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf smollm2-135m-instruct-gguf; build both trees; run artifacts/lat12_run.ps1

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_080904Z_runtime-latency_fc5528c`
