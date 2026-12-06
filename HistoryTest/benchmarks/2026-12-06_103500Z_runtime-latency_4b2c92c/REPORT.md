# 2026-12-06_103500Z_runtime-latency_4b2c92c - PC latency round 2: A/B of LAT-21/22/8, served pacing, LAT-10 prototype, lib + race tests

- **Category:** token-speed
- **Date (UTC):** 2026-12-06T10:35:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 4b2c92cfc4bcba213e0f09fd03c00b602465910c / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_103500Z_runtime-latency_4b2c92c](../../runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md)
- **Entry made:** 2026-12-06T11:39:44Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 1036, failed 0, skipped 8.

## What was measured and why

Confirms round-2 defaults on the 8-core PC and re-runs the race-prone batched tests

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

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 160 | `19bdf2c12fccca9c` |
| `run/RUN.md` | 1492 | `8990b389826a2aa3` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 136 | `90447336e85e86cf` |
| `run/logs/report.log` | 3031 | `a44b94148b57c8a2` |
| `run/results/summary.txt` | 259 | `cf8c0280a5f998ca` |

## How to reproduce

Check out commit `4b2c92cfc4bc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_103500Z_runtime-latency_4b2c92c`
