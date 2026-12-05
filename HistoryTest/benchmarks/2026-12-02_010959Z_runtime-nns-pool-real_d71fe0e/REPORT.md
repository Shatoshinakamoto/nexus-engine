# 2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e - NNS-10 persistent matvec pool vs scoped threads: speed and identical greedy output

- **Category:** token-speed
- **Date (UTC):** 2026-12-02T01:09:59Z
- **Machine:** cloud container
- **Commit / branch:** d71fe0e9 / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e](../../runs/2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

dense phi4mini-q8.nexus: identical=True runs=3+3 tokens=101 decode median ms/token pool 403.3 vs scoped 416.6 (-3.2%), prefill 1.84 vs 1.81 s; all on [398.1, 412.2, 403.3] off [405.6, 423.2, 416.6]
dense qwen05-q8.nexus: identical=True runs=3+3 tokens=128 decode median ms/token pool 62.4 vs scoped 63.9 (-2.2%), prefill 0.33 vs 0.30 s; all on [64.7, 62.4, 61.4] off [63.9, 59.5, 64.4]
sffn=0.75 qwen05-q8.nexus: identical=True runs=3+3 tokens=128 decode median ms/token pool 51.9 vs scoped 55.2 (-6.0%), prefill 2.00 vs 2.00 s; all on [51.9, 47.1, 53.5] off [54.4, 55.7, 55.2]

passed 12, failed 0, skipped not counted.

## What was measured and why

Whether running row-sharded matvecs on a persistent worker pool (default) instead of starting scoped threads per matvec (NEXUS_MATVEC_POOL=0) changes speed, and that greedy output stays identical.

## Setup

Cloud container, 4 vCPU, release build, NEXUS_MATVEC_THREADS default (4). Qwen2.5 0.5B Instruct Q8_0 and Phi-4-mini Q8_0 .nexus (container-local, not committed). Fixed prompt, greedy, up to 128 tokens, SpecOptions off. Three rounds alternating pool on/off per process; Qwen also with NEXUS_NNS_GATE=sffn=0.75. Test tests/nns_matvec_pool_real.rs. A microbenchmark measured about 90 us per 4-thread std::thread::scope on this machine.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
3 rounds of: for p in 1 0: NEXUS_MATVEC_POOL=$p NEXUS_NNS_POOL_MODELS=<models>/qwen05-q8.nexus,<models>/phi4mini-q8.nexus cargo test -q --release -p nexus-runtime --test nns_matvec_pool_real -- --nocapture; NEXUS_NNS_GATE=sffn=0.75 NEXUS_MATVEC_POOL=$p NEXUS_NNS_POOL_MODELS=<models>/qwen05-q8.nexus (same test)
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 64.7 | ms/token | logs/all.log | qwen05-q8.nexus: pool true, prefill 17 tokens 0.26 s, decode 128 tokens 8.28 s (64.7 ms/token) |
| ms_per_token | 398.1 | ms/token | logs/all.log | phi4mini-q8.nexus: pool true, prefill 16 tokens 1.84 s, decode 101 tokens 40.21 s (398.1 ms/token) |
| ms_per_token | 63.9 | ms/token | logs/all.log | qwen05-q8.nexus: pool false, prefill 17 tokens 0.30 s, decode 128 tokens 8.17 s (63.9 ms/token) |
| ms_per_token | 405.6 | ms/token | logs/all.log | phi4mini-q8.nexus: pool false, prefill 16 tokens 1.78 s, decode 101 tokens 40.96 s (405.6 ms/token) |
| ms_per_token | 62.4 | ms/token | logs/all.log | qwen05-q8.nexus: pool true, prefill 17 tokens 0.33 s, decode 128 tokens 7.99 s (62.4 ms/token) |
| ms_per_token | 412.2 | ms/token | logs/all.log | phi4mini-q8.nexus: pool true, prefill 16 tokens 1.92 s, decode 101 tokens 41.64 s (412.2 ms/token) |
| ms_per_token | 59.5 | ms/token | logs/all.log | qwen05-q8.nexus: pool false, prefill 17 tokens 0.30 s, decode 128 tokens 7.61 s (59.5 ms/token) |
| ms_per_token | 423.2 | ms/token | logs/all.log | phi4mini-q8.nexus: pool false, prefill 16 tokens 1.81 s, decode 101 tokens 42.74 s (423.2 ms/token) |
| ms_per_token | 61.4 | ms/token | logs/all.log | qwen05-q8.nexus: pool true, prefill 17 tokens 0.35 s, decode 128 tokens 7.86 s (61.4 ms/token) |
| ms_per_token | 403.3 | ms/token | logs/all.log | phi4mini-q8.nexus: pool true, prefill 16 tokens 1.80 s, decode 101 tokens 40.73 s (403.3 ms/token) |
| ms_per_token | 64.4 | ms/token | logs/all.log | qwen05-q8.nexus: pool false, prefill 17 tokens 0.32 s, decode 128 tokens 8.25 s (64.4 ms/token) |
| ms_per_token | 416.6 | ms/token | logs/all.log | phi4mini-q8.nexus: pool false, prefill 16 tokens 1.87 s, decode 101 tokens 42.08 s (416.6 ms/token) |
| ms_per_token | 51.9 | ms/token | logs/all.log | qwen05-q8.nexus: pool true, prefill 17 tokens 1.99 s, decode 128 tokens 6.64 s (51.9 ms/token) |
| ms_per_token | 54.4 | ms/token | logs/all.log | qwen05-q8.nexus: pool false, prefill 17 tokens 1.94 s, decode 128 tokens 6.96 s (54.4 ms/token) |
| ms_per_token | 47.1 | ms/token | logs/all.log | qwen05-q8.nexus: pool true, prefill 17 tokens 2.11 s, decode 128 tokens 6.02 s (47.1 ms/token) |
| ms_per_token | 55.7 | ms/token | logs/all.log | qwen05-q8.nexus: pool false, prefill 17 tokens 2.20 s, decode 128 tokens 7.13 s (55.7 ms/token) |
| ms_per_token | 53.5 | ms/token | logs/all.log | qwen05-q8.nexus: pool true, prefill 17 tokens 2.00 s, decode 128 tokens 6.85 s (53.5 ms/token) |
| ms_per_token | 55.2 | ms/token | logs/all.log | qwen05-q8.nexus: pool false, prefill 17 tokens 2.00 s, decode 128 tokens 7.07 s (55.2 ms/token) |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

none; timings are noisy (shared cloud CPU), the gains are small

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2672 | `a3e8544704956642` |
| `run/command.txt` | 312 | `c701df7e8b5e654f` |
| `run/environment.md` | 140 | `bb78a37863540362` |
| `run/logs/all.log` | 15987 | `987cff7bc7c856e8` |
| `run/results/summary.txt` | 245 | `5d36f9ed363038c3` |

## How to reproduce

for p in 1 0; do NEXUS_MATVEC_POOL=$p NEXUS_NNS_POOL_MODELS=<qwen05-q8.nexus>,<phi4mini-q8.nexus> cargo test --release -p nexus-runtime --test nns_matvec_pool_real -- --nocapture; done

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e`
