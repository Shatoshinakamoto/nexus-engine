# 2026-12-06_201500Z_runtime-latency_92d821f - LAT-11 prefill attention all items: interleaved A/B (cloud 4 vCPU)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-06T20:15:00Z
- **Machine:** cloud container
- **Commit / branch:** 92d821fdb96a941fdfb7bbe1281179d44dd6f5a1 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_201500Z_runtime-latency_92d821f](../../runs/2026-12-06_201500Z_runtime-latency_92d821f/RUN.md)
- **Entry made:** 2026-12-06T20:41:56Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 0, failed 0, skipped 0.

## What was measured and why

Prefill TTFT and attention kernel time with NEXUS_PREFILL_ATTN_ITEMS on/off; v1 = items x head ranges (prefill.txt), v2 = KV head group x strided items (prefill-v2, kernel-v2); full lab token ids on/off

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
| `run/NOTES.md` | 287 | `073c8bbb9432a696` |
| `run/RUN.md` | 1579 | `a3c24c0b5fe3de73` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 134 | `058488405da376f7` |
| `run/logs/ab.log` | 12523 | `1140df80fc7a3ce3` |
| `run/results/summary.txt` | 259 | `599096e5e15015d9` |

## How to reproduce

Check out commit `92d821fdb96a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_201500Z_runtime-latency_92d821f`
