# 2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b - W1: Q4_0 AVX2 matvec kernel speed-up and load-time weight verification cost (backfilled from the thread and w1-runtime.m

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T13:56:00Z
- **Machine:** cloud container
- **Commit / branch:** e9c1a7b / #249, #256
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b](../../runs/2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b/RUN.md)
- **Entry made:** 2026-12-02T06:30:56Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Q8_0 16.7 tok/s; Q4_0 6.9 -> 10.2 tok/s after the AVX2 kernel; F16 3.5 tok/s. Payload verification at load costs one sequential read of the file, about 0.2 s for 270 MB.

passed not counted, failed not counted, skipped not counted.

## What was measured and why

W4 found q4_0 decoding at half the speed of q8_0. W1 added an AVX2 Q4_0 kernel and measured it, together with the cost of the new payload SHA-256 check at load. The numbers were reported in the thread and docs/qa/real-run/w1-runtime.md but never archived as a run.

## Setup

SmolLM2-135M, 48 tokens, greedy, 4-core cloud CPU; Q8_0, Q4_0 before and after the kernel, F16.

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
| tokens_per_s | 16.7 | tok/s | RUN.md | Q8_0 16.7 tok/s; Q4_0 6.9 -> 10.2 tok/s after the AVX2 kernel; F16 3.5 tok/s. Payload verification at load costs one sequential read of the file, about 0.2 s for 270 MB. |
| tokens_per_s | 10.2 | tok/s | RUN.md | Q8_0 16.7 tok/s; Q4_0 6.9 -> 10.2 tok/s after the AVX2 kernel; F16 3.5 tok/s. Payload verification at load costs one sequential read of the file, about 0.2 s for 270 MB. |
| tokens_per_s | 3.5 | tok/s | RUN.md | Q8_0 16.7 tok/s; Q4_0 6.9 -> 10.2 tok/s after the AVX2 kernel; F16 3.5 tok/s. Payload verification at load costs one sequential read of the file, about 0.2 s for 270 MB. |
| tokens_per_s | 6.7 | tok/s | results/src.2zvr/bug-ledger.md | / RRB-045 / runtime / W4 benchmark / low / open / none / q4_0 decode (6.7 tok/s) is slower than q8_0 (14.2); a W1 matter / |
| tokens_per_s | 10.2 | tok/s | results/src.2zvr/bug-ledger.md | / RRB-052 / runtime / RRW1-07 / medium / fixed / #256 / Q4_0 matvec was scalar (about half the speed of Q8_0); AVX2 kernel added (6.9 to 10.2 tok/s) / |
| tokens_per_s | 11.7 | tok/s | results/src.2zvr/bug-ledger.md | ..., #268, #275, #280 / Closes the main part of `RRB-054`: sharded matvec (identical token ids, 4.4 to 11.7 tok/s on 4 threads), paged KV, continuous batching (8 concurrent chats equal serial replies, |
| tokens_per_s | 16.7 | tok/s | results/src.2zvr/w1-runtime.md | Measured on this CPU (SmolLM2-135M, 48 tokens, greedy): Q8_0 16.7 tok/s, Q4_0 6.9 -> 10.2 tok/s after the new AVX2 |
| tokens_per_s | 10.2 | tok/s | results/src.2zvr/w1-runtime.md | Measured on this CPU (SmolLM2-135M, 48 tokens, greedy): Q8_0 16.7 tok/s, Q4_0 6.9 -> 10.2 tok/s after the new AVX2 |
| tokens_per_s | 3.5 | tok/s | results/src.2zvr/w1-runtime.md | kernel, F16 3.5 tok/s. Loading with payload verification costs one sequential read of the file (about 0.2 s for 270 MB, |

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
| `run/RUN.md` | 1999 | `e0da7312ee1ba9a4` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 137 | `318cc90c269c5119` |
| `run/results/src.2zvr/bug-ledger.md` | 17827 | `642b4e17a86373b4` |
| `run/results/src.2zvr/w1-runtime.md` | 9396 | `c1fc8128fa47f919` |
| `run/results/summary.txt` | 325 | `68c09c3e5b1c48b5` |

## How to reproduce

See docs/qa/real-run/w1-runtime.md.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b`
