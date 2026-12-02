# 2026-11-29_053000Z_ollama_df7b3cf - Sliced SLERP fuse of a 36.6B local pair, served by llama.cpp

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T05:30:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-29_053000Z_ollama_df7b3cf](../../runs/2026-11-29_053000Z_ollama_df7b3cf/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

820 tensors, 9m20s, 1.1 GB peak RAM, cosine to parents 0.9997, quant cosine >= 0.99994; fused model answered 17x23=391 and the primary colours; parent behaves the same

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Streaming SLERP fuse of two same-architecture local MoE models (one Ollama, one LM Studio), then generation from the fused GGUF and from a parent.

## Setup

slice-fuse --method slerp --t 0.5 --out-type q8_0 --workers 12; llama-server (LM Studio build) -ngl 0 at temperature 0 with two prompts

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\runs\fuse-36b (owner PC)` on 2026-11-30T03:54:06Z.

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
| wall_s | 559.7 |  | logs/fuse/runs__fuse-36b__report-attempt1.json | wall_s |
| wall_s | 3941.6 |  | logs/fuse/runs__fuse-36b__report.json | wall_s |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

attempt 1 output crashed llama.cpp (2-D F32 expert biases re-quantized, F3, fixed); parent baseline needed --device none (Vulkan ErrorDeviceLost)

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2360 | `3b4ae94f9cd42015` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 178 | `78ca569c8a946692` |
| `run/logs/fuse/logs__fuse-36b-attempt1.log` | 589 | `91f95b7c3a845aea` |
| `run/logs/fuse/logs__fuse-36b.log` | 597 | `f0ae03699798fcf2` |
| `run/logs/fuse/runs__fuse-36b__report-attempt1.json` | 268472 | `6ac64b39a7196b99` |
| `run/logs/fuse/runs__fuse-36b__report.json` | 266772 | `ae94896751db929e` |
| `run/logs/fuse/runs__fuse-36b__serve__chat-fused.jsonl` | 2951 | `e4fa7956e0798387` |
| `run/logs/fuse/runs__fuse-36b__serve__chat-parentA-retry.jsonl` | 2316 | `7e1734d8d5b41dfb` |
| `run/logs/fuse/runs__fuse-36b__serve__server.log` | 1248 | `79deb3106c840875` |
| `run/results/summary.txt` | 308 | `9f59ad7f31c7db3f` |

## How to reproduce

docs/qa/real-run/w8-600b.md items 11-12

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_053000Z_ollama_df7b3cf`
