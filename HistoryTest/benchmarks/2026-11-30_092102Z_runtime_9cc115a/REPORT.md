# 2026-11-30_092102Z_runtime_9cc115a - RR-SWEEP-01 PC: sweep modes benchmark, Llama 3.1 8B q4_0, 4 questions x 7 configs

- **Category:** sweep
- **Date (UTC):** 2026-11-30T09:21:02Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 9cc115a7146ed95dd48f1454d2316cfca24416a0 / after PR #339
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_092102Z_runtime_9cc115a](../../runs/2026-11-30_092102Z_runtime_9cc115a/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

26/28 correct; 0 rows stopped on a wrong answer; 0 unverified candidates. Both misses are cycles2_k3 reaching its 2-cycle limit before the answer slice (expected by design). Ranked till-answered, doubling and incremental found every answer in 1 cycle with 32-53% of the one-shot prompt tokens and about half the model time.

passed 26, failed 2, skipped not counted.

## What was measured and why

Real-model benchmark of the sweep modes: one-shot full audit vs full in cycles, N cycles, till answered (sequential, ranked, doubling) and incremental, on the seeded planted-fact corpus

## Setup

python -I tests\real\runtime\sweep_bench.py <target>\release\nexus-runtime.exe <A:>\model.nexus --out <A:>\bench2 --questions 4, NEXUS_PREFIX_CACHE=4, release build, CPU backend

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **/tmp/claude-0/sweep/pc/environment.txt:**

### Commands

```
python -I tests/real/runtime/sweep_bench.py nexus-runtime.exe model.nexus --out bench2 --questions 4
```

## Key measurements

No numbers were found automatically; read the summary above and the raw data.

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

cycles2_k3 Q2 and Q3: cycle_limit, answer slice not yet visited (by design of a 2-cycle cap with sequential order). Separate: the debug-build test run had 5 failures from a startup stack overflow (fixed in the next change) and 1 pre-existing Windows path assertion.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2380 | `cb41675db9e85d3a` |
| `run/command.txt` | 101 | `20876425f75f10eb` |
| `run/environment.md` | 133 | `8c4364c8ffdd4a65` |
| `run/results/results-rows.txt` | 3893 | `6cc474afb8aefa4a` |
| `run/results/summary.md` | 440 | `85b35120e5ac00fb` |
| `run/results/summary.txt` | 327 | `0dbcd253cf9b5356` |

## How to reproduce

Check out 9cc115a, build release nexus-runtime, compile a Llama 3.1 8B GGUF to .nexus with q4_0, run the command above

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_092102Z_runtime_9cc115a`
