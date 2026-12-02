# 2026-12-01_101500Z_runtime-deepseek-671b_ebd4065 - 671B prefill profile: disk page faults, not compute, limit both paths

- **Category:** disk-throughput
- **Date (UTC):** 2026-12-01T10:15:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** ebd4065ceb1aa0fccdedf650fc8e921d7f6da378 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-01_101500Z_runtime-deepseek-671b_ebd4065](../../runs/2026-12-01_101500Z_runtime-deepseek-671b_ebd4065/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Token by token 197 s and 176 s to the first token, batched 260 s. Routed experts take 70-75 % of the time in all runs. CPU 6-8 % of 24 cores, disk reads about 0.9 GB/s (an NVMe that reads several times faster). Batching halves the expert passes (4140 vs 8352) but reads as many bytes (185 GB vs 155-174 GB), and has near-idle stretches (1-2 % CPU, about 150 MB/s) that token by token does not.

passed 3, failed 0, skipped not counted.

## What was measured and why

Where the 671B prefill time goes, token by token vs batched, with the NEXUS_LAYER_PROFILE counters, CPU and disk-read sampling.

## Setup

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| read_throughput | 0.9 | GB/s | RUN.md | ...260 s. Routed experts take 70-75 % of the time in all runs. CPU 6-8 % of 24 cores, disk reads about 0.9 GB/s (an NVMe that reads several times faster). Batching halves the expert passes (4140 vs 83 |
| read_throughput | 150 | MB/s | RUN.md | ...8352) but reads as many bytes (185 GB vs 155-174 GB), and has near-idle stretches (1-2 % CPU, about 150 MB/s) that token by token does not.... |
| time_to_first_token | 176 | s | RUN.md | Token by token 197 s and 176 s to the first token, batched 260 s. Routed experts take 70-75 % of the time in all runs. CPU 6-8 % of 24 cores, disk reads about 0.9 GB/s (an NVMe that reads several time |
| ttft_ms | 197007.2 |  | logs/pc_profile.log | [nexus-runtime] prompt_tokens=18 generated_tokens=1 ttft_ms=197007.19 tok/s=0.01 active_ratio=0.057 kv_bytes=5059584 ssm_bytes=0 simd=avx2 |
| tok_per_s | 0.01 |  | logs/pc_profile.log | [nexus-runtime] prompt_tokens=18 generated_tokens=1 ttft_ms=197007.19 tok/s=0.01 active_ratio=0.057 kv_bytes=5059584 ssm_bytes=0 simd=avx2 |
| ttft_ms | 259901.8 |  | logs/pc_profile.log | [nexus-runtime] prompt_tokens=18 generated_tokens=1 ttft_ms=259901.81 tok/s=0.00 active_ratio=0.057 kv_bytes=5059584 ssm_bytes=0 simd=avx2 |
| tok_per_s | 0 |  | logs/pc_profile.log | [nexus-runtime] prompt_tokens=18 generated_tokens=1 ttft_ms=259901.81 tok/s=0.00 active_ratio=0.057 kv_bytes=5059584 ssm_bytes=0 simd=avx2 |
| ttft_ms | 175726.5 |  | logs/pc_profile.log | [nexus-runtime] prompt_tokens=18 generated_tokens=1 ttft_ms=175726.55 tok/s=0.01 active_ratio=0.057 kv_bytes=5059584 ssm_bytes=0 simd=avx2 |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Batched prefill 1.3-1.5x slower than token by token on this model. Analysis: page-fault bound with a shallow read queue; next step a parallel page-in prefetch (commit 169dfa6).

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2141 | `45460a772126c0f5` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 142 | `889cfe745229ff80` |
| `run/logs/pc_profile.log` | 3966 | `f3a04878ce611178` |
| `run/results/summary.txt` | 327 | `ec667a1e26410afe` |

## How to reproduce

Check out commit `ebd4065ceb1a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_101500Z_runtime-deepseek-671b_ebd4065`
