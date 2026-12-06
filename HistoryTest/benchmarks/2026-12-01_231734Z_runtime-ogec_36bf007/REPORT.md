# 2026-12-01_231734Z_runtime-ogec_36bf007 - OGEC-7: generator engines released when idle or short of memory (real speech, music, SD-Turbo)

- **Category:** memory
- **Date (UTC):** 2026-12-01T23:17:34Z
- **Machine:** cloud container
- **Commit / branch:** 36bf007b473446527fc77ede1916068ea77af2f3 / not recorded
- **Verdict of the source run:** fail
- **Source run (full record):** [2026-12-01_231734Z_runtime-ogec_36bf007](../../runs/2026-12-01_231734Z_runtime-ogec_36bf007/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 1; duration 394.8 s.

## What was measured and why

Not described.

## Setup

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
python3 -I tests/real/production/live_ogec_lazy.py target/release/nexus-runtime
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
| `run/NOTES.md` | 842 | `df423ffa8a5ad7bd` |
| `run/RUN.md` | 1476 | `c95e083c0e27eb7e` |
| `run/command.txt` | 143 | `81d3e9f651e99135` |
| `run/environment.md` | 202 | `16a7d30d86719938` |
| `run/logs/output.log` | 5827 | `db93036404b55b3e` |
| `run/results/summary.txt` | 294 | `41f33e0dd2325075` |

## How to reproduce

Check out commit `36bf007b4734` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_231734Z_runtime-ogec_36bf007`
