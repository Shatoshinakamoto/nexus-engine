# 2026-11-30_093455Z_runtime_9cc115a — RR-SWEEP-01 cloud: sweep modes benchmark, Phi-4-mini Q4, 1 question x 4 configs

- **Date (UTC) / duration:** 2026-11-30T09:34:55Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 9cc115a7146ed95dd48f1454d2316cfca24416a0 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Cloud half of the dual verification: one-shot full audit vs ranked till-answered, doubling and incremental, on the fixed evidence parser

## How it was run

NEXUS_PREFIX_CACHE=4 python3 -I tests/real/runtime/sweep_bench.py target/release/nexus-runtime phi4mini.nexus --out bench3 --questions 1 --configs oneshot_full,until_ranked_doubling,until_ranked_k3,incremental_ranked_k3

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4/4 correct, all grounded in 1 cycle. Prompt tokens: one-shot 649, doubling 197, ranked 286, incremental 286. Model time: 613 s, 152 s, 215 s, 222 s (4-core cloud CPU, ~1 tok/s prompt).

passed 4, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Reduced from 2 questions x 7 configs after the cloud container restarted and killed the longer run; the earlier first row (pre-fix binary) was ungrounded only because of the citation bug fixed in PR #339

## How to reproduce

Build release nexus-runtime at 9cc115a or later, compile Phi-4-mini Q4 to .nexus, run the command above

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/corpus.json`: other evidence
- `artifacts/cycles-000-oneshot_full.json`: other evidence
- `artifacts/cycles-001-until_ranked_doubling.json`: other evidence
- `artifacts/cycles-002-until_ranked_k3.json`: other evidence
- `artifacts/cycles-003-incremental_ranked_k3.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_093455Z_runtime_9cc115a`
