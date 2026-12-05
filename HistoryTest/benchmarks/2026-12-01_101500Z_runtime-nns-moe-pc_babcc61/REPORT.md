# 2026-12-01_101500Z_runtime-nns-moe-pc_babcc61 - Qwen3-Coder-30B-A3B expert mass over 1,024 WikiText-2 tokens (PC)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T10:15:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** babcc61d406d68321015351a203a6a175188145b / claude/project-thread-d4u7oq
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-01_101500Z_runtime-nns-moe-pc_babcc61](../../runs/2026-12-01_101500Z_runtime-nns-moe-pc_babcc61/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off row only: perplexity 6.893, 1256.9 ms/token. The run then stopped: Windows could not commit memory for a new worker thread (os error 1455, page file too small). Test time 2,187 s plus a 1 min 57 s build.

passed 0, failed 1, skipped not counted; duration 2304.0 s.

## What was measured and why

Checks whether expert mass 0.8 holds up on a longer text (1,024 WikiText-2 test tokens) on a large MoE model, before suggesting it as a setting.

## Setup

Detached worktree on A:, cargo test --release -p nexus-runtime --test nns_moe real_moe_model_gate_table -- --ignored --nocapture with NEXUS_NNS_MOE_MODEL (Qwen3-Coder-30B-A3B GGUF via direct load), NEXUS_NNS_EVAL_FILE (WikiText-2 test, 248 paragraphs, 178,058 bytes, SHA-256 477569f2...), NEXUS_NNS_EVAL_TOKENS=1024, NEXUS_NNS_MOE_ROWS=mass.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 1256.9 | ms/token | RUN.md | off row only: perplexity 6.893, 1256.9 ms/token. The run then stopped: Windows could not commit memory for a new worker thread (os error 1455, page file too small). Test time 2,187 s plus a 1 min 57 s |
| ms_per_token | 1256.9 | ms/token | logs/pc-mass-1024.log | off: ppl 6.893  1256.9 ms/token  copies 0 MiB |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Commit limit 158 GB (96 GB RAM + 64 GB page file); 27.8 GB free. A background sync process held about 81 GB of committed memory; the model uses about 31 GB. Not a runtime bug: an out-of-memory on the machine. No mass rows were measured.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2303 | `b6e1703606d96754` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 139 | `30bee382873c0d9c` |
| `run/logs/pc-mass-1024.log` | 504 | `3226f1e45eaabc22` |
| `run/results/summary.txt` | 267 | `0b7418e7a7845a90` |

## How to reproduce

Free memory on the PC, then run the same command; see docs/commands/fetch-wikitext-eval.md for the eval file.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_101500Z_runtime-nns-moe-pc_babcc61`
