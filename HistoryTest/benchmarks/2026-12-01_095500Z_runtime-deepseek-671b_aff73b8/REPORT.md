# 2026-12-01_095500Z_runtime-deepseek-671b_aff73b8 - 671B DeepSeek-V3 on the PC: batched prefill A/B (batched slower from disk)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-01T09:55:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** aff73b87d3929335481dd6df93643779fbd2d1ac / not recorded
- **Verdict of the source run:** fail
- **Source run (full record):** [2026-12-01_095500Z_runtime-deepseek-671b_aff73b8](../../runs/2026-12-01_095500Z_runtime-deepseek-671b_aff73b8/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Same answer in all runs (' The capital of France is Paris.'). Time to first token: token by token 210 s and 200 s, batched 423 s. Decode unchanged (10-17 s per token). Private memory 2.0 GB in all runs.

passed 0, failed 1, skipped not counted.

## What was measured and why

Whether NRT-4 batched MLA/MoE prefill speeds up the 671B model memory-mapped from disk (377.8 GB Q4_0, larger than the 96 GB RAM): same prompt token by token, batched, token by token again.

## Setup

nexus-runtime run on the fused Q4_0 split GGUF, --chat, --max-tokens 8, greedy; NEXUS_BATCHED_FORWARD=0 for token by token; watchdog at 40 GB private / 25 min.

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
| speedup | 2.7 | x | RUN.md | Batched prefill was about 2x SLOWER than token by token on this model. It is 2.7x faster on the 16B Lite held in RAM (2026-12-01_095915Z_runtime-deepseek_aff73b8), so the loss is specific to weights p |
| ttft_ms | 210413.5 |  | logs/pc_ab.log | [nexus-runtime] prompt_tokens=18 generated_tokens=7 ttft_ms=210413.51 tok/s=0.02 active_ratio=0.057 kv_bytes=7027200 ssm_bytes=0 simd=avx2 |
| tok_per_s | 0.02 |  | logs/pc_ab.log | [nexus-runtime] prompt_tokens=18 generated_tokens=7 ttft_ms=210413.51 tok/s=0.02 active_ratio=0.057 kv_bytes=7027200 ssm_bytes=0 simd=avx2 |
| ttft_ms | 423336.8 |  | logs/pc_ab.log | [nexus-runtime] prompt_tokens=18 generated_tokens=7 ttft_ms=423336.77 tok/s=0.01 active_ratio=0.057 kv_bytes=7027200 ssm_bytes=0 simd=avx2 |
| tok_per_s | 0.01 |  | logs/pc_ab.log | [nexus-runtime] prompt_tokens=18 generated_tokens=7 ttft_ms=423336.77 tok/s=0.01 active_ratio=0.057 kv_bytes=7027200 ssm_bytes=0 simd=avx2 |
| ttft_ms | 200235.5 |  | logs/pc_ab.log | [nexus-runtime] prompt_tokens=18 generated_tokens=7 ttft_ms=200235.45 tok/s=0.02 active_ratio=0.057 kv_bytes=7027200 ssm_bytes=0 simd=avx2 |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Batched prefill was about 2x SLOWER than token by token on this model. It is 2.7x faster on the 16B Lite held in RAM (2026-12-01_095915Z_runtime-deepseek_aff73b8), so the loss is specific to weights paged in from disk. The working set grew slowly in the batched run, which points at slower paging; not yet profiled. Follow-up: a profiled run with NEXUS_LAYER_PROFILE (commit ebd4065).

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2384 | `12fc757674f0e1a7` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 142 | `364b2c38f1e31798` |
| `run/logs/pc_ab.log` | 2321 | `991afd6451691f7b` |
| `run/results/summary.txt` | 333 | `585e92bc65232c01` |

## How to reproduce

Check out commit `aff73b87d392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_095500Z_runtime-deepseek-671b_aff73b8`
