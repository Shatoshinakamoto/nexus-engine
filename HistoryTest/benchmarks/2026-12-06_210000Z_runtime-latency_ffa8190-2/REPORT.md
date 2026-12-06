# 2026-12-06_210000Z_runtime-latency_ffa8190-2 - PC latency round 3: LAT-11 and transposed hsum A/B, tests

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-06T21:00:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** ffa81903bef5dd1b6ad16cd3de3aabc78b04cc35 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-06_210000Z_runtime-latency_ffa8190-2](../../runs/2026-12-06_210000Z_runtime-latency_ffa8190-2/RUN.md)
- **Entry made:** 2026-12-06T21:39:15Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 1047, failed 0, skipped 7.

## What was measured and why

Checks LAT-11 and the runtime-methods transposed hsum on the 12-core PC

## Setup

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

No numbers were found automatically; read the summary above and the raw data.

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Not analysed in this record; see the logs.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 1534 | `350438dabc68fec7` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 138 | `c96f0f38af450676` |
| `run/logs/report.log` | 2274 | `3dafeb168ce50c67` |
| `run/results/summary.txt` | 382 | `deb6b10b2d913d1e` |

## How to reproduce

Check out commit `ffa81903bef5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_210000Z_runtime-latency_ffa8190-2`
