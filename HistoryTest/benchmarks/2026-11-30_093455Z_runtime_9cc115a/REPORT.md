# 2026-11-30_093455Z_runtime_9cc115a - RR-SWEEP-01 cloud: sweep modes benchmark, Phi-4-mini Q4, 1 question x 4 configs

- **Category:** sweep
- **Date (UTC):** 2026-11-30T09:34:55Z
- **Machine:** cloud container
- **Commit / branch:** 9cc115a7146ed95dd48f1454d2316cfca24416a0 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_093455Z_runtime_9cc115a](../../runs/2026-11-30_093455Z_runtime_9cc115a/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

4/4 correct, all grounded in 1 cycle. Prompt tokens: one-shot 649, doubling 197, ranked 286, incremental 286. Model time: 613 s, 152 s, 215 s, 222 s (4-core cloud CPU, ~1 tok/s prompt).

passed 4, failed 0, skipped not counted.

## What was measured and why

Cloud half of the dual verification: one-shot full audit vs ranked till-answered, doubling and incremental, on the fixed evidence parser

## Setup

NEXUS_PREFIX_CACHE=4 python3 -I tests/real/runtime/sweep_bench.py target/release/nexus-runtime phi4mini.nexus --out bench3 --questions 1 --configs oneshot_full,until_ranked_doubling,until_ranked_k3,incremental_ranked_k3

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
python3 -I tests/real/runtime/sweep_bench.py nexus-runtime phi4mini.nexus --out bench3 --questions 1 --configs oneshot_full,until_ranked_doubling,until_ranked_k3,incremental_ranked_k3
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 1 | tok/s | RUN.md | 4/4 correct, all grounded in 1 cycle. Prompt tokens: one-shot 649, doubling 197, ranked 286, incremental 286. Model time: 613 s, 152 s, 215 s, 222 s (4-core cloud CPU, ~1 tok/s prompt). |
| wall_s | 739 |  | results/results.json | [0].wall_s |
| wall_s | 155.1 |  | results/results.json | [1].wall_s |
| wall_s | 218.3 |  | results/results.json | [2].wall_s |
| wall_s | 225 |  | results/results.json | [3].wall_s |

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
| `run/RUN.md` | 2382 | `184c0970bc0f16ae` |
| `run/artifacts/corpus.json` | 2285 | `ff5bb29d353cd9e8` |
| `run/artifacts/cycles-000-oneshot_full.json` | 408 | `18bf0b766bb19932` |
| `run/artifacts/cycles-001-until_ranked_doubling.json` | 297 | `d308273d95b9a656` |
| `run/artifacts/cycles-002-until_ranked_k3.json` | 317 | `9b71b6be08dabd74` |
| `run/artifacts/cycles-003-incremental_ranked_k3.json` | 317 | `1eaeb19d7baf1a2c` |
| `run/command.txt` | 184 | `e41695cbe6cf4f25` |
| `run/environment.md` | 126 | `f96da0444f8ca978` |
| `run/results/results.json` | 1653 | `a164ed94751e979d` |
| `run/results/summary.md` | 314 | `25dc430bfbfea025` |
| `run/results/summary.txt` | 453 | `8d5605cafba633f3` |

## How to reproduce

Build release nexus-runtime at 9cc115a or later, compile Phi-4-mini Q4 to .nexus, run the command above

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_093455Z_runtime_9cc115a`
