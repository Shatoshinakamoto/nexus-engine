# 2026-11-28_152853Z_runtime-sharded-greedy_7787623 - Real-model greedy parity with sharded matvec

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T15:28:53Z
- **Machine:** cloud container
- **Commit / branch:** 7787623e93140535a2d51c8e55889e66d3cac9e5 / claude/project-thread-n5y0r4
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_152853Z_runtime-sharded-greedy_7787623](../../runs/2026-11-28_152853Z_runtime-sharded-greedy_7787623/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 5, failed 0, skipped 1 (tests); exit code 0; duration 119.2 s.

## What was measured and why

SmolLM2-135M and Qwen2.5-0.5B greedy and chat parity with the HF reference, sharded matvec on (4 threads). Throughput Qwen2.5-0.5B Q8_0 32 tokens: 4.4 tok/s at 1 thread, 11.7 at 4 threads, identical token ids.

## Setup

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v880 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
python3 -I tests/real/runtime/test_greedy_real.py
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 4.4 | tok/s | RUN.md | SmolLM2-135M and Qwen2.5-0.5B greedy and chat parity with the HF reference, sharded matvec on (4 threads). Throughput Qwen2.5-0.5B Q8_0 32 tokens: 4.4 tok/s at 1 thread, 11.7 at 4 threads, identical t |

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
| `run/RUN.md` | 1652 | `7c9d1746edc8198a` |
| `run/command.txt` | 113 | `1a25e8650daace69` |
| `run/environment.md` | 211 | `69580ce6ecadb91f` |
| `run/logs/output.log` | 963 | `09d0b71a850dff30` |
| `run/results/summary.txt` | 264 | `99251fa45bf926b9` |

## How to reproduce

Check out commit `7787623e9314` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_152853Z_runtime-sharded-greedy_7787623`
