# 2026-12-06_210000Z_runtime-latency_ffa8190 - Combined LAT-11 + transposed hsum vs both off (cloud 4 vCPU)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-06T21:00:00Z
- **Machine:** cloud container
- **Commit / branch:** ffa81903bef5dd1b6ad16cd3de3aabc78b04cc35 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_210000Z_runtime-latency_ffa8190](../../runs/2026-12-06_210000Z_runtime-latency_ffa8190/RUN.md)
- **Entry made:** 2026-12-06T21:04:21Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 0, failed 0, skipped 0.

## What was measured and why

Interleaved 3 rounds: prefill 256/1536 TTFT and short decode, NEXUS_PREFILL_ATTN_ITEMS + NEXUS_EXACT_TRANSPOSED_HSUM both on vs both off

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
| `run/NOTES.md` | 275 | `5c9bc95f9e3c1b11` |
| `run/RUN.md` | 1507 | `265d8e07a45ab096` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 134 | `abdfdddd4795b9af` |
| `run/logs/ab.txt` | 3490 | `3efebf9c6cf6f56a` |
| `run/results/summary.txt` | 259 | `1333503ebc02c6d9` |

## How to reproduce

Check out commit `ffa81903bef5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_210000Z_runtime-latency_ffa8190`
