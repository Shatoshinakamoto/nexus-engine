# 2026-12-12_141805Z_decision-primitives_3d006f9 — NXDB-27 decision primitives: accuracy, calibration and speed vs generation (Qwen2.5-0.5B, ARC-Easy + BoolQ)

- **Date (UTC) / duration:** 2026-12-12T14:18:05Z / 1500.0 s
- **Requested by / task or thread:** Design the new database LLM architecture (NXDB-27)
- **Commit / branch / PR:** 3d006f9b / not recorded
- **Area / components under test:** decision-primitives (eval test)
- **Machine:** cloud container

## What was tested and why

First measurement of nexus-runtime decide (choice / yes-no from one prefill) against generating the answer on the same prompts, plus the decision unit tests. Question: do one-prefill decisions keep accuracy, how calibrated are they, and are they faster? Owner rule: LiveCodeBench-style scoring is the main method for model tests; this is a classification-shaped capability, so it is scored with accuracy, ECE, Brier and NLL instead, with the same reproducible, seeded, archived approach.

## How it was run

Release build at 3d006f9b. Model Qwen2.5-0.5B-Instruct Q8_0 GGUF (Apache-2.0, not committed). Items: scripts/decision/prepare_sets.py --arc 200 --boolq 200 --seed 0 (ARC-Easy test rev 210d026f, BoolQ validation rev 35b264d0; item files not committed, SHA-256 in input/sources.json). nexus-runtime decide <model> --items <set>.jsonl --compare-generate 8 (generation first per item, greedy, newline stop; one untimed warm-up). Scored with nxdb decide-eval (nexus-database d5a0e6f + decision.rs). Unit tests: cargo test --release -p nexus-runtime --lib decision:: -- --include-ignored with NEXUS_DECISION_GGUF. 4 vCPU cloud, CPU only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

ARC-Easy 200: decision accuracy 63.5 %, generation 63.0 % (4 unparsed), agreement 98 %, label mass 0.908, median 646 ms vs 867 ms (1.34x), ECE 0.110; temperature 1.34 fitted on first 100, held-out ECE 0.112 -> 0.066, NLL 0.961 -> 0.909; confidence >= 0.9: 71 items, 94 % right. BoolQ 200: accuracy 71.0 % both, agreement 100 %, label mass 0.999, median 1,329 ms vs 1,415 ms (1.06x), ECE 0.149; temperature 2.73, held-out ECE 0.136 -> 0.071, NLL 0.613 -> 0.568. Unit tests 5/5 pass including the real-model test.

passed 7, failed 0, skipped not counted; duration 1500.0 s.

## Failures and analysis

none; speed gain is small for a model that answers in 2-5 tokens (prefill dominates both paths)

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/decision/prepare_sets.py --out DIR --arc 200 --boolq 200 --seed 0; nexus-runtime decide <qwen2.5-0.5b-instruct-q8_0.gguf> --items DIR/arc-easy.jsonl --compare-generate 8 > a.jsonl; nxdb decide-eval a.jsonl (same for boolq)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/arc-easy.stderr.log`: log of the run
- `logs/logs/boolq.stderr.log`: log of the run
- `logs/logs/unit-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/sources.json`: test project as it was given to the test
- `results/res/arc-easy.decide.jsonl`: result file
- `results/res/arc-easy.eval.json`: result file
- `results/res/boolq.decide.jsonl`: result file
- `results/res/boolq.eval.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141805Z_decision-primitives_3d006f9`
