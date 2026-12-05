# 2026-11-28_154754Z_w1-ram-probe_48a8747 - w1-ram-probe

- **Category:** memory
- **Date (UTC):** 2026-11-28T15:47:54Z
- **Machine:** cloud container
- **Commit / branch:** 48a8747 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_154754Z_w1-ram-probe_48a8747](../../runs/2026-11-28_154754Z_w1-ram-probe_48a8747/RUN.md)
- **Entry made:** 2026-12-02T06:29:40Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 48.7 s.

## What was measured and why

RAM probe parsers (macOS sysctl/vm_stat) and platform probe not returning the 4 GiB fallback; workspace tests build

## Setup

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
bash -c cargo test -p nexus-runtime --lib ram_probe && cargo test --workspace --no-run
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
| `run/RUN.md` | 1371 | `2edf8bbf6638442a` |
| `run/command.txt` | 150 | `b41619ca0e980d81` |
| `run/environment.md` | 201 | `cc72ea3bc10db375` |
| `run/logs/output.log` | 28895 | `bd2b172bc613f416` |
| `run/results/summary.txt` | 220 | `eca29bbf78dfb8a9` |

## How to reproduce

Check out commit `48a8747` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_154754Z_w1-ram-probe_48a8747`
