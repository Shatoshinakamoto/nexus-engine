# 2026-11-30_225412Z_runtime-cube_f12f56c - RCR-2 benchmark: serial vs batched vs sliced pipeline, Qwen 2.5 0.5B q8, 4-core cloud

- **Category:** token-speed
- **Date (UTC):** 2026-11-30T22:54:12Z
- **Machine:** cloud container
- **Commit / branch:** f12f56cf67c9a18c05be2017c3445e2477d89d36 / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_225412Z_runtime-cube_f12f56c](../../runs/2026-11-30_225412Z_runtime-cube_f12f56c/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 207.8 s.

## What was measured and why

Does running the model as a Rubik's Cube depth ring (layer slices, one worker thread per slice, sessions circulating in tiles) beat today's batched pass on a real model? Greedy decode, 4/8/16 sessions x 16 tokens after an 8-token prompt; outputs must match across modes (ids_sha256).

## Setup

Model: Ollama registry qwen2.5:0.5b GGUF (blob sha256 c5396e06...0515) compiled with nexus-ollama compile --policy q8_0. cargo build --release -p nexus-runtime --example cube_bench; benchmarks/cube_bench_matrix.sh MODEL. Cloud container, 4 vCPU.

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
benchmarks/cube_bench_matrix.sh /home/user/models/qwen/qwen2.5-0.5b-q8.nexus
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
| `run/RUN.md` | 1917 | `692f9df3eb4c5f9d` |
| `run/command.txt` | 140 | `820b22dbc228bd1a` |
| `run/environment.md` | 201 | `ec3ab878f559ba57` |
| `run/logs/output.log` | 3756 | `e6c064bb371cd1ec` |
| `run/results/summary.txt` | 294 | `7dabb655ae6e36ca` |

## How to reproduce

benchmarks/cube_bench_matrix.sh /path/qwen2.5-0.5b-q8.nexus

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_225412Z_runtime-cube_f12f56c`
