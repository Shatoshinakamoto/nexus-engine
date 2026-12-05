# 2026-11-30_033000Z_ollama_df7b3cf - 671B fuse DeepSeek-V3-0324 + R1-0528, resume, sliced reload, llama.cpp answer

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-30T03:30:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_033000Z_ollama_df7b3cf](../../runs/2026-11-30_033000Z_ollama_df7b3cf/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

9 shards 377.8 GB, 2.5 GB peak private, 61 tensors via MLA adapter, last shard cosine to parents 0.9995; reload 671.03B params full coverage 8m22s; fused model answered 391 (0.1 tok/s)

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Linear t=0.5 fuse of two 671B DeepSeek models (both MIT) whose GGUFs differ in MLA kv_b layout, to Q4_0; sliced reload and generation from the fused model.

## Setup

slice-fuse --method linear --t 0.5 --out-type q4_0 --workers 12 (then --resume); slice-run --budget auto --sweeps 1; llama-server --no-repack --load-mode mmap -ngl 0 --device none

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\runs\fuse-671b (owner PC)` on 2026-11-30T03:54:06Z.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **cpu:** Ryzen 9 5900X
- **ram:** 96 GB
- **disk:** A: NVMe
- **os:** Windows 11 Pro 26300

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 0.1 | tok/s | RUN.md | 9 shards 377.8 GB, 2.5 GB peak private, 61 tensors via MLA adapter, last shard cosine to parents 0.9995; reload 671.03B params full coverage 8m22s; fused model answered 391 (0.1 tok/s) |
| tokens_per_s | 0.19 | tok/s | logs/fuse-671b/runs__fuse-671b__03-server.log | 8.30.333.918 I slot print_timing: id  0 / task 0 / prompt eval time =   89559.50 ms /    17 tokens ( 5268.21 ms per token,     0.19 tokens per second) |
| ms_per_token | 5268.2 | ms/token | logs/fuse-671b/runs__fuse-671b__03-server.log | 8.30.333.918 I slot print_timing: id  0 / task 0 / prompt eval time =   89559.50 ms /    17 tokens ( 5268.21 ms per token,     0.19 tokens per second) |
| tokens_per_s | 0.1 | tok/s | logs/fuse-671b/runs__fuse-671b__03-server.log | 8.30.333.928 I slot print_timing: id  0 / task 0 /        eval time =    9813.19 ms /     2 tokens ( 9813.19 ms per token,     0.10 tokens per second) |
| ms_per_token | 9813.2 | ms/token | logs/fuse-671b/runs__fuse-671b__03-server.log | 8.30.333.928 I slot print_timing: id  0 / task 0 /        eval time =    9813.19 ms /     2 tokens ( 9813.19 ms per token,     0.10 tokens per second) |
| wall_s | 139.5 |  | logs/fuse-671b/runs__fuse-671b__out__fuse-progress.jsonl | wall_s |
| wall_s | 139.5 |  | logs/fuse-671b/runs__fuse-671b__report-resume.json | wall_s |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

attempt 1 refused as architecture-mismatch (F6, fixed with MLA adapter); attempt 2 stopped on a full disk after 8/9 shards and lost their fidelity numbers (F10, fixed with --resume and fuse-progress.jsonl); llama.cpp CPU repack wanted a 377 GB buffer (run with --no-repack)

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 3193 | `b9a66af9a2cb4d74` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 178 | `651c0f2dabe82ece` |
| `run/logs/fuse-671b/run-fuse-671b-tail.sh` | 1281 | `3b1f075073562703` |
| `run/logs/fuse-671b/run-fuse-671b.sh` | 1614 | `68e2538f0bc05fbe` |
| `run/logs/fuse-671b/runs__fuse-671b__00-fuse-attempt1-mismatch.log` | 114 | `6ff81bedd4d0a5ba` |
| `run/logs/fuse-671b/runs__fuse-671b__01-fuse-attempt2-diskfull.log` | 121 | `3e8b50e8ca503a1d` |
| `run/logs/fuse-671b/runs__fuse-671b__01-fuse-resume.log` | 1536 | `e24d234e416cc798` |
| `run/logs/fuse-671b/runs__fuse-671b__01-outputs.txt` | 1068 | `ced661f2bd1443c9` |
| `run/logs/fuse-671b/runs__fuse-671b__02-slice-attempt2.log` | 167 | `1fb12a46b3ec23f4` |
| `run/logs/fuse-671b/runs__fuse-671b__02-slice.log` | 980 | `8270030570a62297` |
| `run/logs/fuse-671b/runs__fuse-671b__03-chat.json` | 651 | `ba735a938a5cf106` |
| `run/logs/fuse-671b/runs__fuse-671b__03-server-attempt3-repack.log` | 1379 | `241d6afeea8fc690` |
| `run/logs/fuse-671b/runs__fuse-671b__03-server.log` | 1738 | `d6cca86978612129` |
| `run/logs/fuse-671b/runs__fuse-671b__03-timing.txt` | 42 | `00ebc86b6bf7a0a3` |
| `run/logs/fuse-671b/runs__fuse-671b__out__fuse-progress.jsonl` | 274 | `e61228f8006fcf47` |
| `run/logs/fuse-671b/runs__fuse-671b__report-resume.json` | 11321 | `e4fc2f963f71e896` |
| `run/results/summary.txt` | 319 | `c8b515b25c908e4d` |

## How to reproduce

docs/qa/real-run/w8-600b.md items 13-13b

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_033000Z_ollama_df7b3cf`
