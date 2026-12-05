# 2026-12-01_104202Z_runtime-deepseek_abf0abd - Batched MLA on main's batched MoE, with forced weight prefetch: bit-identity and Lite prefill speed

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-01T10:42:02Z
- **Machine:** cloud container
- **Commit / branch:** abf0abd075b3a17939c375ac99305145bb5cd1fb / claude/project-thread-hn5ooy
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_104202Z_runtime-deepseek_abf0abd](../../runs/2026-12-01_104202Z_runtime-deepseek_abf0abd/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 68.1 s.

## What was measured and why

After merging main (RCR-3 expert-major batch_moe_block) and adding the page-in prefetch: tests/batched_mla_moe.rs with NEXUS_EXPERT_PREFETCH=1 forcing the prefetch on (it is off by default for a model that fits in RAM), to show it changes no result and costs little when the weights are already in memory.

## Setup

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18
- Environment variable set (name only, value never recorded): `NEXUS_EXPERT_PREFETCH`
- Environment variable set (name only, value never recorded): `NEXUS_REAL_DEEPSEEK_MODEL`
- Environment variable set (name only, value never recorded): `NEXUS_REAL_DEEPSEEK_FULL`

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
cargo test --release -p nexus-runtime --test batched_mla_moe -- --nocapture --test-threads 1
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
| `run/RUN.md` | 1778 | `fd764ecff3d05092` |
| `run/command.txt` | 156 | `ab78f129ce6d5510` |
| `run/environment.md` | 471 | `2a6d6b4c3b3def5e` |
| `run/logs/output.log` | 791 | `805a3fe2e2779cde` |
| `run/results/summary.txt` | 257 | `6e525872f02fff2c` |

## How to reproduce

Check out commit `abf0abd075b3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_104202Z_runtime-deepseek_abf0abd`
