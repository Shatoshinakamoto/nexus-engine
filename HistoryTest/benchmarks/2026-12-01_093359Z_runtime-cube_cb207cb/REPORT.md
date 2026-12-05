# 2026-12-01_093359Z_runtime-cube_cb207cb - RCR-10 slice pipeline re-measured on a 12-core PC

- **Category:** token-speed
- **Date (UTC):** 2026-12-01T09:33:59Z
- **Machine:** user PC (Windows)
- **Commit / branch:** cb207cb4b8e7f7b4f411ff5c98585f7145473a99 / main
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_093359Z_runtime-cube_cb207cb](../../runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

All 33 runs finished; generated ids identical across modes for each session count. tok/s whole/serial/best pipeline: 4 sessions 25.74/9.95/24.84; 8: 39.42/9.81/20.52; 16: 30.15/8.08/26.68; 32: 52.47/9.76/35.02 (whole with 12 threads 42.53). The batched whole pass stays fastest on 12 cores; the slice pipeline does not beat it.

passed 33, failed 0, skipped not counted.

## What was measured and why

Re-measure the Rubik's Cube slice pipeline (RCR-10) against the batched whole pass and serial sessions on the owner's 12-core PC, with a real model (llama3.2:1b, Ollama blob sha256 74701a8c35f6c8d9a4b91f3f3497643001d63e0c7a84e085bed452548fa88d45) compiled to q8_0 on the A: drive.

## Setup

cube_bench example from a temporary worktree at commit cb207cb on A:; 4/8/16/32 sessions x 16 tokens; modes serial, whole (8 and 12 threads), pipeline (2/4/8 slices x 1/2 threads). 33 runs, greedy decoding.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **CPU:** AMD Ryzen 9 5900X (12 cores / 24 threads)
- **RAM:** 96 GiB
- **OS:** Windows

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_second | 9.95 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 25.7 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 13.3 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 22.2 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 19.4 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 23.1 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 24.4 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 24.8 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 9.81 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 39.4 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 11.7 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 14.4 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 12.8 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 20.5 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 16.8 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 18.4 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 8.08 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 30.1 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 9.47 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 15.7 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 13.1 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 21.7 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 17 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 26.7 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 9.76 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 52.5 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 14.2 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 22.5 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 12.5 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 35 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 12.9 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 22.3 |  | results/results.jsonl | tokens_per_second |
| tokens_per_second | 42.5 |  | results/results.jsonl | tokens_per_second |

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
| `run/RUN.md` | 2175 | `03df5b4c1e2d9b14` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 180 | `50c7e74e28b6f525` |
| `run/results/results.jsonl` | 6903 | `c66e2433a316322c` |
| `run/results/summary.txt` | 265 | `705c8b307c645546` |

## How to reproduce

cargo run --release -p nexus-runtime --example cube_bench -- <model.nexus> (see docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md section 3a)

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_093359Z_runtime-cube_cb207cb`
