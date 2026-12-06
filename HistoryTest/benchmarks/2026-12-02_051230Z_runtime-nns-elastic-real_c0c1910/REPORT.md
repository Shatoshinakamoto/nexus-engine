# 2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910 - NNS-9 elastic precision, second policy, Granite 4 Tiny off/2/4/8 GiB

- **Category:** memory
- **Date (UTC):** 2026-12-02T05:12:30Z
- **Machine:** cloud container
- **Commit / branch:** c0c19105 / claude/project-thread-d4u7oq
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910](../../runs/2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off: ppl 10.794, 267 ms/token, RSS 7,100 MiB. 2 GiB: 10.911, 555 ms, 4,335 MiB. 4 GiB: 10.680, 359 ms, 6,253 MiB. 8 GiB: 10.788, 282 ms, 6,642 MiB. Peak RSS 7,150 MiB in every row.

passed 4, failed 0, skipped not counted; duration 960.0 s.

## What was measured and why

Same check after slower rebalancing and releasing demoted experts' pages.

## Setup

One process per setting: off, budget=2, 4, 8 GiB.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
NEXUS_NNS_ELASTIC={off|budget=<GiB>} NEXUS_NNS_ELASTIC_MODEL=<granite4-tiny-q8.nexus> cargo test -q --release -p nexus-runtime --test nns_moe real_moe_model_elastic_row -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 267 | ms/token | RUN.md | off: ppl 10.794, 267 ms/token, RSS 7,100 MiB. 2 GiB: 10.911, 555 ms, 4,335 MiB. 4 GiB: 10.680, 359 ms, 6,253 MiB. 8 GiB: 10.788, 282 ms, 6,642 MiB. Peak RSS 7,150 MiB in every row. |
| ms_per_token | 267 | ms/token | logs/granite1.log | elastic off: ppl 10.7944, 267 ms/token, RSS 7100 MiB (peak 7154), None |
| ms_per_token | 555 | ms/token | logs/granite1.log | elastic budget=2: ppl 10.9111, 555 ms/token, RSS 4335 MiB (peak 7152), Some(ElasticStats { budget_bytes: 2147483648, hot_runs: 24917, cold_runs: 22843, copies_built: 5623, copies_evicted: 4814, copy_b |
| ms_per_token | 359 | ms/token | logs/granite1.log | elastic budget=4: ppl 10.6799, 359 ms/token, RSS 6253 MiB (peak 7152), Some(ElasticStats { budget_bytes: 4294967296, hot_runs: 36864, cold_runs: 10896, copies_built: 1657, copies_evicted: 39, copy_byt |
| ms_per_token | 282 | ms/token | logs/granite1.log | elastic budget=8: ppl 10.7882, 282 ms/token, RSS 6642 MiB (peak 7153), Some(ElasticStats { budget_bytes: 8589934592, hot_runs: 46919, cold_runs: 841, copies_built: 481, copies_evicted: 0, copy_bytes:  |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Peak stayed at the model size: loading reads every page once, and expert pages were not released until each expert was first used. Fixed in the final policy.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 164 | `8986ade9c0d9763d` |
| `run/RUN.md` | 1859 | `a9cd3f1594522f69` |
| `run/command.txt` | 184 | `a262c2c6ef308e94` |
| `run/environment.md` | 143 | `d8f60741570d66ac` |
| `run/logs/granite1.log` | 2596 | `2ffaf8206353f727` |
| `run/results/summary.txt` | 243 | `f09853023818262a` |

## How to reproduce

Check out commit `c0c19105` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910`
