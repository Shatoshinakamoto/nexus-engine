# 2026-12-02_044930Z_runtime-nns-idle_7e2eed8 - NNS-8 idle server CPU and RSS with Qwen2.5 0.5B loaded

- **Category:** other
- **Date (UTC):** 2026-12-02T04:49:30Z
- **Machine:** cloud container
- **Commit / branch:** 7e2eed8a / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-02_044930Z_runtime-nns-idle_7e2eed8](../../runs/2026-12-02_044930Z_runtime-nns-idle_7e2eed8/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Plain serve: 11 threads, RSS 743 MiB, 0 ticks in 30 s. --max-sessions 4: 12-13 threads, RSS 743 MiB, 0 ticks in 30 s and 0 ticks in 120 s (0.0 % CPU).

passed 3, failed 0, skipped not counted; duration 210.0 s.

## What was measured and why

Does the serving process use CPU while idle with a model loaded (plain and with --max-sessions 4 continuous batching)?

## Setup

idle_measure.sh: serve one model (hard link in a temp models dir), one chat request to load it, wait 2 s, then sum utime+stime per thread id over the idle window from /proc.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
idle_measure.sh target/release/nexus-runtime <qwen05-q8.nexus> {0|4} {30|120}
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
| `run/NOTES.md` | 250 | `5ffe4f58be2bf5f5` |
| `run/RUN.md` | 1859 | `1d74b84fd13dcbaf` |
| `run/artifacts/idle_measure.sh` | 1793 | `c8af6420c0c9dd49` |
| `run/command.txt` | 78 | `e17e1a8ba392bf3c` |
| `run/environment.md` | 135 | `bde5259d454d7da7` |
| `run/logs/idle1.log` | 202 | `89756c4c5434779c` |
| `run/results/summary.txt` | 232 | `e9a29fca6587ea59` |

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-02_044930Z_runtime-nns-idle_7e2eed8`
