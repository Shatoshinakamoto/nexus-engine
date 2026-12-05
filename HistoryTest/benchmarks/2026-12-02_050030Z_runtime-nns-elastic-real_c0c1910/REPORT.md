# 2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910 - NNS-9 elastic precision, first policy (rebalance every 256 uses), Granite 4 Tiny at 2 GiB

- **Category:** memory
- **Date (UTC):** 2026-12-02T05:00:30Z
- **Machine:** cloud container
- **Commit / branch:** c0c19105 / claude/project-thread-d4u7oq
- **Verdict of the source run:** fail
- **Source run (full record):** [2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910](../../runs/2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910/RUN.md)
- **Entry made:** 2026-12-02T06:22:44Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Perplexity 10.917 (off 10.794 in the later run), 751 ms/token, end RSS 5,863 MiB, peak 7,267 MiB. 9,780 copies built, 8,971 evicted.

passed 0, failed 1, skipped not counted; duration 366.0 s.

## What was measured and why

Elastic precision on a real MoE: do cold experts from 4-bit copies keep quality and cut resident memory?

## Setup

Granite 4.0 H Tiny Q8_0 .nexus, built-in 199-token passage, budget 2 GiB; first policy: hot set rebuilt every 256 expert uses, pages released only when a copy is built.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
NEXUS_NNS_ELASTIC=budget=2 NEXUS_NNS_ELASTIC_MODEL=<granite4-tiny-q8.nexus> cargo test -q --release -p nexus-runtime --test nns_moe real_moe_model_elastic_row -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 751 | ms/token | RUN.md | Perplexity 10.917 (off 10.794 in the later run), 751 ms/token, end RSS 5,863 MiB, peak 7,267 MiB. 9,780 copies built, 8,971 evicted. |
| ms_per_token | 751 | ms/token | logs/granite0.log | elastic budget=2: ppl 10.9165, 751 ms/token, RSS 5863 MiB (peak 7267), Some(ElasticStats { budget_bytes: 2147483648, hot_runs: 29558, cold_runs: 18202, copies_built: 9780, copies_evicted: 8971, copy_b |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

The hot set churned and the copies thrashed, so memory stayed high and decoding was slow. Fixed in the final policy (rebalance every 4,096 uses, release pages of demoted experts, release all expert pages when elastic precision starts).

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 161 | `7f5f141532153a71` |
| `run/RUN.md` | 2057 | `cc666e0007dadf8f` |
| `run/command.txt` | 174 | `350f89d94b91c35e` |
| `run/environment.md` | 143 | `8be240a5a5774776` |
| `run/logs/granite0.log` | 815 | `b1b83e9dbe57ae54` |
| `run/results/summary.txt` | 240 | `fa2d2cdc3c808c6a` |

## How to reproduce

Check out commit `c0c19105` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910`
