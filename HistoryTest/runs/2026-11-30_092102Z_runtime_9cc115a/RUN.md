# 2026-11-30_092102Z_runtime_9cc115a — RR-SWEEP-01 PC: sweep modes benchmark, Llama 3.1 8B q4_0, 4 questions x 7 configs

- **Date (UTC) / duration:** 2026-11-30T09:21:02Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 9cc115a7146ed95dd48f1454d2316cfca24416a0 / after PR #339
- **Area / components under test:** runtime (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Real-model benchmark of the sweep modes: one-shot full audit vs full in cycles, N cycles, till answered (sequential, ranked, doubling) and incremental, on the seeded planted-fact corpus

## How it was run

python -I tests\real\runtime\sweep_bench.py <target>\release\nexus-runtime.exe <A:>\model.nexus --out <A:>\bench2 --questions 4, NEXUS_PREFIX_CACHE=4, release build, CPU backend

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

26/28 correct; 0 rows stopped on a wrong answer; 0 unverified candidates. Both misses are cycles2_k3 reaching its 2-cycle limit before the answer slice (expected by design). Ranked till-answered, doubling and incremental found every answer in 1 cycle with 32-53% of the one-shot prompt tokens and about half the model time.

passed 26, failed 2, skipped not counted.

## Failures and analysis

cycles2_k3 Q2 and Q3: cycle_limit, answer slice not yet visited (by design of a 2-cycle cap with sequential order). Separate: the debug-build test run had 5 failures from a startup stack overflow (fixed in the next change) and 1 pre-existing Windows path assertion.

## Verdict: pass

Second verification on the owner's PC (A: drive) per the dual-verification rule

## How to reproduce

Check out 9cc115a, build release nexus-runtime, compile a Llama 3.1 8B GGUF to .nexus with q4_0, run the command above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results-rows.txt`: result file
- `results/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_092102Z_runtime_9cc115a`
