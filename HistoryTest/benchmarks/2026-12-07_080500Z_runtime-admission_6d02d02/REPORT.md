# 2026-12-07_080500Z_runtime-admission_6d02d02 - R9 A/B: FIFO vs shortest-prompt-first admission, 4 long + 8 short requests (Qwen2.5-0.5B)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-07T08:05:00Z
- **Machine:** cloud container
- **Provenance:** measured: the numbers come from the source run, executed on the machine named above
- **Commit / branch:** 6d02d023 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-07_080500Z_runtime-admission_6d02d02](../../runs/2026-12-07_080500Z_runtime-admission_6d02d02/RUN.md)
- **Entry made:** 2026-12-07T08:22:31Z by `scripts/bench_archive.py add`

## Summary in plain words

Short requests mean 73.2/77.6 s (FIFO) -> 11.5/11.3 s (shortest), p95 74.7/79.2 -> 20.8/19.7 s. Long requests mean 53.6/55.3 -> 55.1/55.0 s. Total wall 74.7/79.2 -> 73.8/75.4 s. 0 refused.

passed 1, failed not counted, skipped not counted.

## What was measured and why

Latency of short requests queued behind long prompts with 2 running slots, FIFO admission against shortest-first (opt-in at this commit)

## Setup

NEXUS_BATCH_ADMIT=fifo|shortest alternated twice: python3 -I scripts/real/admission_order_probe.py qwen2.5-0.5b-instruct 4 8 5000 (serve --max-sessions 2, f16 compile, 4 vCPU, release build)

Only a written report of this run is available here: the raw logs are not in this folder.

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
| wall_s | 74.7 |  | results/adm1/admit.jsonl | wall_s |
| wall_s | 73.8 |  | results/adm1/admit.jsonl | wall_s |
| wall_s | 79.2 |  | results/adm1/admit.jsonl | wall_s |
| wall_s | 75.4 |  | results/adm1/admit.jsonl | wall_s |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

### Analysis given when the entry was made

Shortest-first admission cuts short-request latency behind long prompts about 6.5x with unchanged long-request and total time.

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 1880 | `6607841a3e3caf47` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 136 | `f35e69f3288b67e2` |
| `run/results/adm1/admit.jsonl` | 887 | `665f064475aad3b9` |
| `run/results/summary.txt` | 251 | `e1ccf3d070138b29` |

## How to reproduce

Check out commit `6d02d023` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-07_080500Z_runtime-admission_6d02d02`
