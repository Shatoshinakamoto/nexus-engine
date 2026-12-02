# 2026-12-01_153845Z_runtime-cube_a179ac3 - RCR-14 benchmark matrix in the cloud: Qwen 2.5 0.5B q8 and Granite 3 MoE 1B

- **Category:** token-speed
- **Date (UTC):** 2026-12-01T15:38:45Z
- **Machine:** cloud container
- **Commit / branch:** a179ac3 / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_153845Z_runtime-cube_a179ac3](../../runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Qwen served: 15.3 / 23.1 / 25.7 / 25.4 tok/s at 1/4/8/12 sessions (28.9 to 48.5 tok/s per GB); inter-token p50 54 / 134 / 233 / 357 ms; injection enters within one to two ticks (161 to 754 ms p50), undo within one tick (60 to 341 ms); KV fragmentation average 14.3 %. Slice axis at 8 sessions: whole 31.2 tok/s, pipeline 13.6 / 18.2 / 20.9 at 2/4/8 slices: whole pass best. Granite MoE: whole pass 17.5 tok/s, pipeline 13.6 / 23.2 / 33.2 at 2/4/8 slices: the 8-slice stage-parallel ring is 1.9x faster than the batched whole pass for this MoE model; identical ids in every mode. Granite served requests end early at end-of-text (11 to 31 tokens each), so its served tok/s include much prefill and few undos were reached (0/0/2/5).

passed 2, failed 0, skipped not counted.

## What was measured and why

Served-path benchmark (continuous batching) for 1/4/8/12 sessions with one injection and one undo per request, and the slice-count axis (whole pass vs stage-parallel pipeline with 2/4/8 slices) at 8 sessions.

## Setup

benchmarks/cube_bench_report.sh MODEL 64 on 4 vCPU / 15 GB RAM. Qwen: qwen2.5-0.5b-q8.nexus (529 MB). Granite 3 MoE 1B: model.gguf loaded directly, sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9. The script's final auto_tune line printed an 'advice' field at this commit, since removed (serving does not read a slice setting).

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

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 25.4 | tok/s | RUN.md | Qwen served: 15.3 / 23.1 / 25.7 / 25.4 tok/s at 1/4/8/12 sessions (28.9 to 48.5 tok/s per GB); inter-token p50 54 / 134 / 233 / 357 ms; injection enters within one to two ticks (161 to 754 ms p50), un |
| tokens_per_s | 31.2 | tok/s | RUN.md | ...do within one tick (60 to 341 ms); KV fragmentation average 14.3 %. Slice axis at 8 sessions: whole 31.2 tok/s, pipeline 13.6 / 18.2 / 20.9 at 2/4/8 slices: whole pass best. Granite MoE: whole pass |
| tokens_per_s | 17.5 | tok/s | RUN.md | ...e 31.2 tok/s, pipeline 13.6 / 18.2 / 20.9 at 2/4/8 slices: whole pass best. Granite MoE: whole pass 17.5 tok/s, pipeline 13.6 / 23.2 / 33.2 at 2/4/8 slices: the 8-slice stage-parallel ring is 1.9x  |
| speedup | 1.9 | x | RUN.md | ...le pass 17.5 tok/s, pipeline 13.6 / 23.2 / 33.2 at 2/4/8 slices: the 8-slice stage-parallel ring is 1.9x faster than the batched whole pass for this MoE model; identical ids in every mode. Granite  |
| tokens_per_second | 4.48 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 6.33 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 8.84 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 10.1 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 17.5 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 13.6 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 23.2 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 33.2 |  | logs/bench_granite.jsonl | tokens_per_second |
| tokens_per_second | 15.3 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 23.1 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 25.6 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 25.4 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 31.2 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 13.6 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 18.2 |  | logs/bench_qwen.jsonl | tokens_per_second |
| tokens_per_second | 20.9 |  | logs/bench_qwen.jsonl | tokens_per_second |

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
| `run/RUN.md` | 2657 | `c87360a622fe5dc5` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 131 | `c5586d40b4181814` |
| `run/logs/bench_granite.jsonl` | 3769 | `05b6bf15f80e888f` |
| `run/logs/bench_qwen.jsonl` | 3780 | `5a520e63d4946cae` |
| `run/results/summary.txt` | 234 | `7cfde893345397e6` |

## How to reproduce

Check out commit `a179ac3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_153845Z_runtime-cube_a179ac3`
