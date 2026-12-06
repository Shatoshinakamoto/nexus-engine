# 2026-12-06_221000Z_runtime-latency_7cf0781 - PC decode re-check of exact hsum variants 0/1/rows

- **Category:** token-speed
- **Date (UTC):** 2026-12-06T22:10:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 7cf0781de821dfea3c79e6311404bb4f04547d7a / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_221000Z_runtime-latency_7cf0781](../../runs/2026-12-06_221000Z_runtime-latency_7cf0781/RUN.md)
- **Entry made:** 2026-12-06T22:21:26Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 54, failed 0, skipped 1.

## What was measured and why

Decides the default of NEXUS_EXACT_TRANSPOSED_HSUM for decode on the 5900X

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
| `run/RUN.md` | 1382 | `38072faf488144bc` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 136 | `8526f28dac486637` |
| `run/logs/report.log` | 1417 | `bd3ac5bcb4bdeb0c` |
| `run/results/summary.txt` | 257 | `94dc3196e3f9faba` |

## How to reproduce

Check out commit `7cf0781de821` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_221000Z_runtime-latency_7cf0781`
