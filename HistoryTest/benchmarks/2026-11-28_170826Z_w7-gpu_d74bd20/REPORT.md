# 2026-11-28_170826Z_w7-gpu_d74bd20 - gpu-test and kernel tests including the GPU one pass on both cards

- **Category:** gpu
- **Date (UTC):** 2026-11-28T17:08:26Z
- **Machine:** user PC (Windows)
- **Commit / branch:** d74bd203 / main
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_170826Z_w7-gpu_d74bd20](../../runs/2026-11-28_170826Z_w7-gpu_d74bd20/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Not described.

## Setup

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **os:** Windows 11 Pro 10.0.26300
- **gpu:** RX 7900 XT and RX 580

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
| `run/RUN.md` | 1355 | `39d6ec3a2f14aaeb` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 154 | `ad378d39711f3efc` |
| `run/logs/f-gpukernels.log` | 2988 | `ba02de12b41b5232` |
| `run/logs/f-gputest.json` | 1144 | `17e4680793065c04` |
| `run/results/summary.txt` | 248 | `798740f1bd0c67ca` |

## How to reproduce

Check out commit `d74bd203` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_170826Z_w7-gpu_d74bd20`
