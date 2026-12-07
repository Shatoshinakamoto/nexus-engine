# 2026-12-07_035000Z_runtime-latency_52d55d2 - LAT-9 MLA heads on the matvec pool vs scoped threads (synthetic DeepSeek-V2)

- **Category:** token-speed
- **Date (UTC):** 2026-12-07T03:50:00Z
- **Machine:** cloud container
- **Commit / branch:** 52d55d227b230a12ef35c07d2d56b14b8a0ef51f / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-07_035000Z_runtime-latency_52d55d2](../../runs/2026-12-07_035000Z_runtime-latency_52d55d2/RUN.md)
- **Entry made:** 2026-12-07T03:51:03Z by `scripts/bench_archive.py add`

## Summary in plain words

passed 0, failed 0, skipped 0.

## What was measured and why

Per-token decode cost at 256-512 context on the 2-layer synthetic fixture, NEXUS_MLA_POOL on/off, 3 interleaved rounds; logits hash must match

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
| `run/NOTES.md` | 238 | `8581b9b62ca6a769` |
| `run/RUN.md` | 1530 | `5887dba8e7e1d165` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 134 | `57819e9ea1ca961a` |
| `run/logs/mla.log` | 734 | `4091c028caa0ad88` |
| `run/results/summary.txt` | 259 | `d184119d73584dc1` |

## How to reproduce

Check out commit `52d55d227b23` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-07_035000Z_runtime-latency_52d55d2`
