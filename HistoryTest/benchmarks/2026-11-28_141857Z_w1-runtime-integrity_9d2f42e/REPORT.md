# 2026-11-28_141857Z_w1-runtime-integrity_9d2f42e - RR-W1 weight verification at load on a real compiled model

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-28T14:18:57Z
- **Machine:** cloud container
- **Commit / branch:** 9d2f42e8e4e446b97933db04da384b194ce4b0c3 / claude/project-thread-vkwi0g
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_141857Z_w1-runtime-integrity_9d2f42e](../../runs/2026-11-28_141857Z_w1-runtime-integrity_9d2f42e/RUN.md)
- **Entry made:** 2026-12-02T06:29:40Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 3.8 s.

## What was measured and why

Flipped byte fails closed, NEXUS_VERIFY_WEIGHTS=0 skips, trailing bytes refused.

## Setup

Compile SmolLM2 F16, corrupt copies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v880 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
python3 -I tests/real/runtime/test_integrity_real.py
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
| `run/RUN.md` | 1439 | `09d2fad5cc98c102` |
| `run/command.txt` | 116 | `034cb2ba09b99509` |
| `run/environment.md` | 209 | `9ef3d4cab5c7ee38` |
| `run/logs/output.log` | 344 | `7aad4647badae016` |
| `run/results/summary.txt` | 260 | `5a277763d2550275` |

## How to reproduce

python3 -I tests/real/runtime/test_integrity_real.py

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_141857Z_w1-runtime-integrity_9d2f42e`
