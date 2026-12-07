# 2026-12-07_040500Z_runtime-latency_beccd10 - LAT-9 real DeepSeek-V2-Lite decode: MLA heads on pool vs scoped threads

- **Category:** token-speed
- **Date (UTC):** 2026-12-07T04:05:00Z
- **Machine:** cloud container
- **Commit / branch:** beccd10ddf019c43f41b2d39e993f28714c70df2 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-07_040500Z_runtime-latency_beccd10](../../runs/2026-12-07_040500Z_runtime-latency_beccd10/RUN.md)
- **Entry made:** 2026-12-07T04:05:16Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 0, failed 0, skipped 0.

## What was measured and why

Decode tok/s with NEXUS_MLA_POOL on/off on the real 15.7B MoE (27 MLA layers), same token ids required

## Setup

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

No numbers were found automatically; read the summary above and the raw data.

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 166 | `f08f16bfd3cb400e` |
| `run/RUN.md` | 1490 | `bbd462ceae5e5a7e` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 134 | `089acea9eb78881c` |
| `run/logs/mla-real.log` | 1076 | `8029cb2c9901da30` |
| `run/results/summary.txt` | 259 | `f8764e5ce8a14124` |

## How to reproduce

Check out commit `beccd10ddf01` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-07_040500Z_runtime-latency_beccd10`
