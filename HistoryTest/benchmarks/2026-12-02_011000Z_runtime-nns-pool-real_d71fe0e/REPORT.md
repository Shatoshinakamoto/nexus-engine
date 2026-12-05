# 2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e - NNS-10 matvec pool first trial (pool only in the single matvec path)

- **Category:** token-speed
- **Date (UTC):** 2026-12-02T01:10:00Z
- **Machine:** cloud container
- **Commit / branch:** d71fe0e9 / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e](../../runs/2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Greedy output identical in all 6 runs per model. Median decode ms/token pool vs scoped: Qwen2.5 0.5B 61.7 vs 65.3; Phi-4-mini 416.3 vs 434.8.

passed 6, failed 0, skipped not counted.

## What was measured and why

First trial before the pool was also used for batched, gated and predicted-row matvecs.

## Setup

Same as the final run, uncommitted tree on d71fe0e9's parent with only matvec_sharded on the pool; dense only, 3 rounds.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
3 rounds of NEXUS_MATVEC_POOL=1/0 NEXUS_NNS_POOL_MODELS=<models> cargo test -q --release -p nexus-runtime --test nns_matvec_pool_real -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 58.5 | ms/token | logs/run.log | qwen05-q8.nexus: pool true, prefill 17 tokens 0.24 s, decode 128 tokens 7.48 s (58.5 ms/token) |
| ms_per_token | 418.7 | ms/token | logs/run.log | phi4mini-q8.nexus: pool true, prefill 16 tokens 1.89 s, decode 101 tokens 42.29 s (418.7 ms/token) |
| ms_per_token | 68.5 | ms/token | logs/run.log | qwen05-q8.nexus: pool false, prefill 17 tokens 0.29 s, decode 128 tokens 8.76 s (68.5 ms/token) |
| ms_per_token | 436.8 | ms/token | logs/run.log | phi4mini-q8.nexus: pool false, prefill 16 tokens 1.96 s, decode 101 tokens 44.12 s (436.8 ms/token) |
| ms_per_token | 61.7 | ms/token | logs/run.log | qwen05-q8.nexus: pool true, prefill 17 tokens 0.30 s, decode 128 tokens 7.90 s (61.7 ms/token) |
| ms_per_token | 394.7 | ms/token | logs/run.log | phi4mini-q8.nexus: pool true, prefill 16 tokens 1.85 s, decode 101 tokens 39.86 s (394.7 ms/token) |
| ms_per_token | 59.5 | ms/token | logs/run.log | qwen05-q8.nexus: pool false, prefill 17 tokens 0.33 s, decode 128 tokens 7.61 s (59.5 ms/token) |
| ms_per_token | 416.4 | ms/token | logs/run.log | phi4mini-q8.nexus: pool false, prefill 16 tokens 1.86 s, decode 101 tokens 42.05 s (416.4 ms/token) |
| ms_per_token | 61.8 | ms/token | logs/run.log | qwen05-q8.nexus: pool true, prefill 17 tokens 0.27 s, decode 128 tokens 7.92 s (61.8 ms/token) |
| ms_per_token | 416.3 | ms/token | logs/run.log | phi4mini-q8.nexus: pool true, prefill 16 tokens 2.05 s, decode 101 tokens 42.05 s (416.3 ms/token) |
| ms_per_token | 65.3 | ms/token | logs/run.log | qwen05-q8.nexus: pool false, prefill 17 tokens 0.28 s, decode 128 tokens 8.35 s (65.3 ms/token) |
| ms_per_token | 434.8 | ms/token | logs/run.log | phi4mini-q8.nexus: pool false, prefill 16 tokens 1.84 s, decode 101 tokens 43.91 s (434.8 ms/token) |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

none

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 179 | `7a3d57f01f1ba2db` |
| `run/RUN.md` | 1635 | `f7ab9c276c9207aa` |
| `run/command.txt` | 149 | `f313c3ef32994196` |
| `run/environment.md` | 140 | `ec389d7b166668a6` |
| `run/logs/run.log` | 10375 | `6893859513dc95ab` |
| `run/results/summary.txt` | 244 | `50ec5cd0546a7797` |

## How to reproduce

See the final run.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_011000Z_runtime-nns-pool-real_d71fe0e`
