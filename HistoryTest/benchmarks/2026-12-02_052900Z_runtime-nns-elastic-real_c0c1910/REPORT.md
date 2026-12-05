# 2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910 - NNS-9 elastic precision, final policy, Granite 4 Tiny off/2/4/6 GiB

- **Category:** memory
- **Date (UTC):** 2026-12-02T05:29:00Z
- **Machine:** cloud container
- **Commit / branch:** c0c19105 / claude/project-thread-d4u7oq
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910](../../runs/2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off: ppl 10.794, 262 ms/token, RSS end 7,100 MiB. 2 GiB: ppl 10.911 (+1.1 %), 558 ms/token, end 3,257 MiB. 4 GiB: 10.680 (-1.1 %), 358 ms, 5,188 MiB. 6 GiB: 10.705, 329 ms, 5,535 MiB. Loaded RSS 7,093 MiB and peak about 7,100 MiB in every row.

passed 4, failed 0, skipped not counted; duration 430.0 s.

## What was measured and why

Elastic precision on a real MoE with the final policy: quality, speed and resident memory per budget.

## Setup

One process per setting; RSS read right after load, at the end, and the peak (VmHWM).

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
| ms_per_token | 262 | ms/token | RUN.md | off: ppl 10.794, 262 ms/token, RSS end 7,100 MiB. 2 GiB: ppl 10.911 (+1.1 %), 558 ms/token, end 3,257 MiB. 4 GiB: 10.680 (-1.1 %), 358 ms, 5,188 MiB. 6 GiB: 10.705, 329 ms, 5,535 MiB. Loaded RSS 7,093 |
| ms_per_token | 558 | ms/token | RUN.md | off: ppl 10.794, 262 ms/token, RSS end 7,100 MiB. 2 GiB: ppl 10.911 (+1.1 %), 558 ms/token, end 3,257 MiB. 4 GiB: 10.680 (-1.1 %), 358 ms, 5,188 MiB. 6 GiB: 10.705, 329 ms, 5,535 MiB. Loaded RSS 7,093 |
| ms_per_token | 262 | ms/token | logs/granite2.log | elastic off: ppl 10.7944, 262 ms/token, RSS loaded 7093 end 7100 MiB (peak 7154), None |
| ms_per_token | 558 | ms/token | logs/granite2.log | elastic budget=2: ppl 10.9111, 558 ms/token, RSS loaded 7093 end 3257 MiB (peak 7097), Some(ElasticStats { budget_bytes: 2147483648, hot_runs: 24917, cold_runs: 22843, copies_built: 5623, copies_evict |
| ms_per_token | 358 | ms/token | logs/granite2.log | elastic budget=4: ppl 10.6799, 358 ms/token, RSS loaded 7093 end 5188 MiB (peak 7096), Some(ElasticStats { budget_bytes: 4294967296, hot_runs: 36864, cold_runs: 10896, copies_built: 1657, copies_evict |
| ms_per_token | 329 | ms/token | logs/granite2.log | elastic budget=6: ppl 10.7048, 329 ms/token, RSS loaded 7093 end 5535 MiB (peak 7097), Some(ElasticStats { budget_bytes: 6442450944, hot_runs: 43778, cold_runs: 3982, copies_built: 1209, copies_evicte |
| ms_per_token | 262.2 |  | results/granite2.jsonl | ms_per_token |
| ms_per_token | 557.7 |  | results/granite2.jsonl | ms_per_token |
| ms_per_token | 357.8 |  | results/granite2.jsonl | ms_per_token |
| ms_per_token | 328.7 |  | results/granite2.jsonl | ms_per_token |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Peak RSS is set by loading, which reads every page of the file once; elastic precision lowers the steady state, not the load peak. At 2 GiB the cold experts do not fit the copy half of the budget, so copies are rebuilt (2.1x slower).

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 162 | `82aad34ef52f03dd` |
| `run/RUN.md` | 2016 | `f67dceb0740090fc` |
| `run/command.txt` | 184 | `a262c2c6ef308e94` |
| `run/environment.md` | 143 | `e83613df57872665` |
| `run/logs/granite2.log` | 2787 | `291c494731834652` |
| `run/results/granite2.jsonl` | 1384 | `6b734b58391ab0de` |
| `run/results/summary.txt` | 243 | `9a0c501efdb12b46` |

## How to reproduce

Same command on commit c0c19105.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910`
