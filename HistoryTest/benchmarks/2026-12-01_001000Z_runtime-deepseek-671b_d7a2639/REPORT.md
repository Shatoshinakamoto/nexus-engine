# 2026-12-01_001000Z_runtime-deepseek-671b_d7a2639 - 671B DeepSeek-V3 generates natively in nexus-runtime from the fused Q4_0 split GGUF (zero-copy)

- **Category:** disk-throughput
- **Date (UTC):** 2026-12-01T00:10:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** d7a2639712097b377c0a936ce5841a0d00127f59 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_001000Z_runtime-deepseek-671b_d7a2639](../../runs/2026-12-01_001000Z_runtime-deepseek-671b_d7a2639/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

France: ' The capital of France is Paris. It' (8-token limit); 12x12: ' 12 times 12 is 144.'; 45395 of 45395 tensors in place, 0 MiB transcoded; TTFT 141 s / 172 s (prefill about 11 s per prompt token from QLC-backed mmap), about 9-12 s per later token; active_ratio 0.057; private memory 2.0 GB, no swapping.

passed 2, failed 0, skipped not counted.

## What was measured and why

First native NEXUS generation from the 671B DeepSeek model: nexus-runtime loads the 9-shard fused Q4_0 GGUF directly (split-set support, PR #372) with every tensor used in place, runs MLA + DeepSeek MoE natively and answers two fixed questions. No Ollama or llama.cpp in the loop.

## Setup

Owner's PC (Ryzen 9 5900X, 96 GB RAM), worktree on A: at d7a26397, cargo build --release -p nexus-runtime; nexus-runtime run <fused-00001-of-00009.gguf> --chat with two prompts, greedy, under a memory/time watchdog. Step 3a on 4d063722 (Q4_K_M shard 1, before split support) kept as the expected refusal.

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
| ttft_ms | 141274.6 |  | logs/pc-report.log | [nexus-runtime] prompt_tokens=13 generated_tokens=8 ttft_ms=141274.60 tok/s=0.04 active_ratio=0.057 kv_bytes=5621760 ssm_bytes=0 simd=avx2 |
| tok_per_s | 0.04 |  | logs/pc-report.log | [nexus-runtime] prompt_tokens=13 generated_tokens=8 ttft_ms=141274.60 tok/s=0.04 active_ratio=0.057 kv_bytes=5621760 ssm_bytes=0 simd=avx2 |
| ttft_ms | 171939.9 |  | logs/pc-report.log | [nexus-runtime] prompt_tokens=19 generated_tokens=9 ttft_ms=171939.88 tok/s=0.03 active_ratio=0.057 kv_bytes=7870464 ssm_bytes=0 simd=avx2 |
| tok_per_s | 0.03 |  | logs/pc-report.log | [nexus-runtime] prompt_tokens=19 generated_tokens=9 ttft_ms=171939.88 tok/s=0.03 active_ratio=0.057 kv_bytes=7870464 ssm_bytes=0 simd=avx2 |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Step 3a (pre-#372, Q4_K_M shard 1 only) refused as expected: missing ffn_norm in layer 9; 77.6 GB transcoded. Not a failure of the tested commit.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2545 | `9bbe78a1b7916b7a` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 142 | `f62ac5bd2ae5c180` |
| `run/logs/pc-report.log` | 3060 | `b5e7d511026ee1c2` |
| `run/results/summary.txt` | 273 | `17bf19a8a989c97f` |

## How to reproduce

On a machine with the fused 671B Q4_0 split GGUF: cargo build --release -p nexus-runtime at d7a26397 or later; nexus-runtime run <fused-00001-of-00009.gguf> --chat --prompt 'What is the capital of France?' --max-tokens 8

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_001000Z_runtime-deepseek-671b_d7a2639`
