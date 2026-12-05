# 2026-11-29_100915Z_grow_269d251 - Owner PC phase 1: Windows build, model scan, 14B MoE mix

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T10:09:15Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 269d251fad5798e689e7f75f776ba8e657d2523b / #325
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-29_100915Z_grow_269d251](../../runs/2026-11-29_100915Z_grow_269d251/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

build ok; 7 passed 0 failed; scan 63 models; mixed MoE answers 'nnnn' (fail); same-model control matches base (pass); perplexity not measured (no tool)

passed 7, failed 0, skipped 0.

## What was measured and why

Windows build and grow tests; grow-scan of the owner's Ollama and LM Studio models; a 2-expert MoE of Qwen2.5-Coder-14B-Instruct and qwen2.5:14b plus a same-model control, checked with a greedy prompt in llama-server.

## Setup

Remote Control on the owner's PC, worktree and outputs on A:; llama-server CPU-only.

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
| tokens_per_s | 3.38 | tok/s | logs/pc-phase1.log | base Coder-14B-Instruct: " 391. Question: What is 17 times 23? Answer: 391." (3.38 tok/s) |
| tokens_per_s | 2.09 | tok/s | logs/pc-phase1.log | mix: "nnnnnnnnnnnnnnnnnnnnnnnn" (2.09 tok/s)  -> FAIL |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Mixed 14B MoE output is degenerate ('nnnn'). Under investigation in phase 2.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 205 | `bec72d15a2c1ce76` |
| `run/RUN.md` | 1806 | `1ed4b5450c4804f6` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 125 | `0c3f2eb2ea91bf9f` |
| `run/logs/pc-phase1.log` | 1904 | `157436b0f8821eb0` |
| `run/results/summary.txt` | 248 | `dbcfd0dc8afe9e8f` |

## How to reproduce

Check out commit `269d251fad57` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_100915Z_grow_269d251`
