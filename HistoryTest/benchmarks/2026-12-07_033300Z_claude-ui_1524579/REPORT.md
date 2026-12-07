# 2026-12-07_033300Z_claude-ui_1524579 - LAT-D1 chat render benchmark: 50-turn chat, memoised messages vs before

- **Category:** other
- **Date (UTC):** 2026-12-07T03:33:00Z
- **Machine:** cloud container
- **Commit / branch:** 1524579958809b3dc7822b5647d24843638b4962 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-07_033300Z_claude-ui_1524579](../../runs/2026-12-07_033300Z_claude-ui_1524579/RUN.md)
- **Entry made:** 2026-12-07T03:41:42Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 0, failed 0, skipped 0.

## What was measured and why

Chromium ScriptDuration/TaskDuration per streamed demo reply after 50 turns; 3 interleaved rounds of 5 replies; before = dist built from main, after = memoised Message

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
| `run/NOTES.md` | 273 | `90bd7eea00a1e56c` |
| `run/RUN.md` | 1531 | `8e66f0c4a4054efa` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 128 | `0088589584319949` |
| `run/logs/ab.log` | 4085 | `010bdd17d219f185` |
| `run/results/summary.txt` | 253 | `73391b4d33d8830c` |

## How to reproduce

Check out commit `152457995880` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-07_033300Z_claude-ui_1524579`
