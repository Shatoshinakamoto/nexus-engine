# 2026-12-01_153100Z_runtime-cube_a179ac3 - RCR-14 benchmark matrix on the owner's PC (Ryzen 9 5900X, llama3.2:1b q8_0)

- **Category:** token-speed
- **Date (UTC):** 2026-12-01T15:31:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** a179ac34fe4467d31c7dd12bce4907ea6f58bf14 / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_153100Z_runtime-cube_a179ac3](../../runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Served: 10.5 / 26.5 / 33.4 / 37.0 tok/s at 1/4/8/12 sessions (8.0 to 28.1 tok/s per GB); inter-token p50 168 / 121 / 182 / 245 ms; injection p50 191 to 713 ms; undo p50 122 to 238 ms; KV fragmentation average 14.2 %. Slice axis: whole 46.4 tok/s, pipeline 14.8 / 20.7 / 23.3 at 2/4/8 slices; whole pass best; identical ids in every mode.

passed 8, failed 0, skipped not counted.

## What was measured and why

Same matrix as the cloud run: served path 1/4/8/12 sessions with injection and undo, and the slice axis at 8 sessions.

## Setup

Detached worktree on A:, CARGO_TARGET_DIR on A:. Model: Ollama llama3.2:1b GGUF compiled to q8_0 .nexus (1,318,576,768 bytes, sha256 5354A92C...3436). serve_bench MODEL n 64 8 for n in 1 4 8 12; cube_bench whole 8 16; NEXUS_MATVEC_THREADS=1 cube_bench pipeline 8 16 s for s in 2 4 8. Hardware: AMD Ryzen 9 5900X, 12 cores / 24 threads, 95.9 GB RAM.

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
| tokens_per_s | 37 | tok/s | RUN.md | Served: 10.5 / 26.5 / 33.4 / 37.0 tok/s at 1/4/8/12 sessions (8.0 to 28.1 tok/s per GB); inter-token p50 168 / 121 / 182 / 245 ms; injection p50 191 to 713 ms; undo p50 122 to 238 ms; KV fragmentation |
| tokens_per_s | 46.4 | tok/s | RUN.md | ...ction p50 191 to 713 ms; undo p50 122 to 238 ms; KV fragmentation average 14.2 %. Slice axis: whole 46.4 tok/s, pipeline 14.8 / 20.7 / 23.3 at 2/4/8 slices; whole pass best; identical ids in every  |
| tokens_per_second | 10.5 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 26.5 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 33.4 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 37 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 46.4 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 14.8 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 20.7 |  | logs/bench_pc.jsonl | tokens_per_second |
| tokens_per_second | 23.3 |  | logs/bench_pc.jsonl | tokens_per_second |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

A first pass used the model file from the earlier RCR-10 run (A:\nexus-tests\cube\model-q8.nexus). After one good run every load was refused by the runtime's payload SHA-256 check. A fresh compile from the same GGUF differs from that file in exactly one byte (offset 1,186,873,468: 0x28 vs 0x20, one flipped bit) with no write to the file since 04:39: a silent storage or memory fault on the PC, correctly refused. The damaged file was kept on A: for diagnosis; the results above are from the fresh copy, whose hash was unchanged after the matrix.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2697 | `272da277c3323c69` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 133 | `0814b72b28817679` |
| `run/logs/bench_pc.jsonl` | 3679 | `d670e8abfe62b970` |
| `run/results/summary.txt` | 264 | `57e4920b77036893` |

## How to reproduce

Check out commit `a179ac34fe44` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_153100Z_runtime-cube_a179ac3`
