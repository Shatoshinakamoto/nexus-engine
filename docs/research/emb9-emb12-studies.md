# EMB-9 (blackboard) and EMB-12 (cliché library) studies

Date: 2026-12-09. Plan rows EMB-9 and EMB-12 in
[EMBODIED-INTELLIGENCE-DB-PLAN.md](../roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md). Both are [study] rows: build only if a
measurement shows a real gain over a plain single-model edit. Script
[`scripts/research/emb12_study.py`](../../scripts/research/emb12_study.py), tasks
[`emb12_tasks.py`](../../scripts/research/emb12_tasks.py); evidence is the HistoryTest run linked from the plan rows.

## Setup

- Model: Qwen2.5-Coder-1.5B-Instruct Q4_K_M (Apache-2.0, SHA-256 `cc324af0…b046`, checked against Hugging Face),
  served by the native `nexus-runtime serve` (release build) on the 4-core cloud box, CPU only.
- 24 Python edit tasks, each one function + a change request + a hidden test that fails on the original. 16 are
  "cliché-shaped" (a guard, clamp, range check, type check, strip/lower, dedupe, default, memoize); 8 are not.
  The split and the oracle answers were fixed before any model run; `--selfcheck` proves every test is solvable
  (24/24) and fails on the original code (24/24).
- Conditions: **free** (rewrite the function, greedy); **cliché** (pick one of 10 named patterns and fill its slots
  as JSON, rendered by code; "none" falls back to free); **best3** (3 sampled free rewrites at T=0.8, first that
  passes wins); **board3-test** (3 specialist prompts post a rewrite + confidence, first that passes wins);
  **board3-conf** (same board, the controller picks the highest confidence without running the test).

## Results (solved / tasks)

| Condition | All 24 | Cliché-shaped 16 | Other 8 |
|---|---:|---:|---:|
| free (baseline) | 22 | 14 | 8 |
| cliché | 15 | 15 | 0 |
| best3 (3 calls) | 23 | 15 | 8 |
| board3-test (3 calls) | 24 | 16 | 8 |
| board3-conf (3 calls) | 24 | 16 | 8 |

About 27 s per task for all five conditions (6,968 completion tokens in total).

## What it shows

- **EMB-12 clichés: no real gain.** On cliché-shaped tasks the library solved one more task than free form (15 vs
  14). On the other 8 tasks the model never answered "none": it forced a pattern (`clamp_param` 4 times,
  `default_if_none` 4 times) and failed all 8, where free form solved all 8. So the library helps only behind a gate
  that checks the test and falls back, and that is just best-of-n with one extra candidate.
- **EMB-9 blackboard: no measured gain over the compute-matched baseline.** board3-test solved one more task than
  best3 (24 vs 23), which is within noise on 24 tasks. The baseline is already at 22/24, so the task set is near the
  ceiling for this model. Self-reported confidence carries no signal: 70 of 72 were 0.9 or higher, and board3-conf
  scored the same as board3-test only because nearly every candidate was right anyway.

## Decision

Neither is built. The code graph's hash-checked `code_replace` + test + `code_undo` loop already gives the safety the
cliché idea was after, and a test-checked retry (best-of-n) gives the same accuracy as a blackboard without new tables.
Revisit with a harder task set (multi-file edits, a larger model) if an agent run shows edit failures that these two
would address; the harness and tasks are kept for that.

## Limits

One small model, 24 single-function Python tasks, one run per condition (sampling seeds 1-3). The tasks and the
library were written by the same author, which favours clichés, and they still did not win.
