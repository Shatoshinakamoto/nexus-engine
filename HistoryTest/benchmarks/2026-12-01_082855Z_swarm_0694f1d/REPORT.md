# 2026-12-01_082855Z_swarm_0694f1d - SWM-8 slice exchange: multi-peer, liar caught, resume, server refusals

- **Category:** other
- **Date (UTC):** 2026-12-01T08:28:55Z
- **Machine:** cloud container
- **Commit / branch:** 0694f1d2cc1c9ba5ec7c8e549407ada6fb3b174c / claude/project-thread-u4polm
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_082855Z_swarm_0694f1d](../../runs/2026-12-01_082855Z_swarm_0694f1d/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 59, failed 0, skipped 0 (tests); exit code 0; duration 6.8 s.

## What was measured and why

nexus-swarm unit tests (request codec, answer codec, slice-to-file mapping with checked arithmetic, safe names) and the exchange lab over real loopback swarm sessions: a 4 MiB two-file model completes from a full and a half seeder with byte-identical files and both peers used; a peer that corrupts chunks is banned and its slices refetched; a forged manifest is refused; a download stops at half, reopens with progress kept and fetches only the missing half; the server refuses zero/oversize/out-of-bounds chunks, slices it lacks, unknown swarms and garbage, says busy under the upload cap, and denies once seeding is switched off; bad names, duplicate names and the disk cap are refused. Plus all earlier swarm tests and clippy.

## Setup

cargo test in the cloud container (loopback only)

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
bash -c cargo test -p nexus-swarm 2>&1 && cargo clippy -p nexus-swarm --all-targets 2>&1 | tail -1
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
| `run/RUN.md` | 2038 | `e4e4743a81bd6064` |
| `run/command.txt` | 162 | `acb64bf5d504a806` |
| `run/environment.md` | 195 | `e4d2e96a4b93b36b` |
| `run/logs/output.log` | 4877 | `760a3a4560bda546` |
| `run/results/summary.txt` | 246 | `695be67e270efe6a` |

## How to reproduce

cargo test -p nexus-swarm

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_082855Z_swarm_0694f1d`
