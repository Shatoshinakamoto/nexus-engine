# 2026-12-01_144858Z_runtime-deepseek-671b_169dfa6 - 671B prefill A/B on the owner's PC: page-in prefetch on vs off, batched vs token by token

- **Category:** disk-throughput
- **Date (UTC):** 2026-12-01T14:48:58Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 169dfa6e / claude/project-thread-hn5ooy
- **Verdict of the source run:** fail
- **Source run (full record):** [2026-12-01_144858Z_runtime-deepseek-671b_169dfa6](../../runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

(a) batched + prefetch: 471.8 s to the first token, routed experts 543 s, peak 70.9 GB, disk 387 MB/s. (b) token by token + prefetch: no token in 1500 s, killed. (c) batched without prefetch: 346.3 s to the first token, routed experts 356 s, peak 86.4 GB, disk 423 MB/s. (a) and (c) both answered 'The capital of France is Paris.'

passed 2, failed 1, skipped not counted.

## What was measured and why

Whether the NRT-4 parallel page-in prefetch (auto on for models larger than half the RAM) speeds up the 671B prefill from disk, batched and token by token.

## Setup

Three runs on the owner's PC from A:\nexus-tests\671b-prefetch (run-all.ps1, run-watch.ps1, summarize.ps1): (a) batched with prefetch, (b) token by token (NEXUS_BATCHED_FORWARD=0) with prefetch, (c) batched with NEXUS_EXPERT_PREFETCH=0. Same prompt, greedy, NEXUS_LAYER_PROFILE=1, 40 GB private-memory and 1500 s limits. The numbers here are the ones the PC session reported to this thread; its raw logs stay on the PC in that folder and were not copied to the cloud.

Only a written report of this run is available here: the raw logs are not in this folder.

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
| read_throughput | 387 | MB/s | RUN.md | (a) batched + prefetch: 471.8 s to the first token, routed experts 543 s, peak 70.9 GB, disk 387 MB/s. (b) token by token + prefetch: no token in 1500 s, killed. (c) batched without prefetch: 346.3 s  |
| read_throughput | 423 | MB/s | RUN.md | ...(c) batched without prefetch: 346.3 s to the first token, routed experts 356 s, peak 86.4 GB, disk 423 MB/s. (a) and (c) both answered 'The capital of France is Paris.'... |
| time_to_first_token | 471.8 | s | RUN.md | (a) batched + prefetch: 471.8 s to the first token, routed experts 543 s, peak 70.9 GB, disk 387 MB/s. (b) token by token + prefetch: no token in 1500 s, killed. (c) batched without prefetch: 346.3 s  |
| time_to_first_token | 346.3 | s | RUN.md | ...387 MB/s. (b) token by token + prefetch: no token in 1500 s, killed. (c) batched without prefetch: 346.3 s to the first token, routed experts 356 s, peak 86.4 GB, disk 423 MB/s. (a) and (c) both an |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Prefetch made both paths slower: the extra readers compete with the demand page faults on this drive instead of hiding them (36 % slower batched; token by token went from about 3 minutes in the earlier run to no token in 25 minutes). Batched without prefetch is still slower than the earlier token-by-token times (176-197 s), although the drive was about 1.3x slower this day. Product change: prefetch is now opt-in, and models larger than half the RAM prefill token by token unless NEXUS_BATCHED_FORWARD=1.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2941 | `83d942e1e2f4ee59` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 142 | `7601bd121bec1b5f` |
| `run/results/summary.txt` | 320 | `aca36c1f41d14875` |

## How to reproduce

On a PC with the 671B shards: build commit 169dfa6e in release, then run A:\nexus-tests\671b-prefetch\run-all.ps1 and summarize.ps1 -Tag <tag> for each tag.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_144858Z_runtime-deepseek-671b_169dfa6`
