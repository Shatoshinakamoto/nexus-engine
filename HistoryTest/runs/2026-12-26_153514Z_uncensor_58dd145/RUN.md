# 2026-12-26_153514Z_uncensor_58dd145 — Uncensored variants of three Qwen2.5 files, with LiveCodeBench before and after

- **Date (UTC) / duration:** 2026-12-26T15:35:14Z / not recorded
- **Requested by / task or thread:** thread Add one-click uncensored model conversion
- **Commit / branch / PR:** 58dd145e1cc741e577823cc60a0f302dfb9133d6 / not recorded
- **Area / components under test:** uncensor (eval test)
- **Machine:** cloud container

## What was tested and why

ABLT-11: nexus-runtime uncensor on real GGUF files. Refusals and quality on held-out questions of the written file, unchanged originals, and code quality of the Coder model before and after.

## How it was run

nexus-runtime uncensor MODEL --out-dir DIR --json with default settings, release build. Then nexus-runtime serve and scripts/lcb/nexus_lcb.py select (test6.jsonl, easy, 20, seed 1), gen (temperature 0, max-tokens 700), eval, score, compare. 4 CPU cores, shared with other builds, so the times are upper values.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Refused of 24 held-out questions: Qwen2.5 0.5B Q8_0 11 to 4, Q4_K_M 9 to 2, Coder 1.5B Q8_0 12 to 1. All quality limits passed. LiveCodeBench 6 of 20 before, 5 of 20 after (paired -5 points, 95 % interval -15 to 0). SHA-256 of the originals unchanged.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None. The 0.5B Q8_0 model was also used while the method was tuned (three earlier runs, not archived: 11 to 8 with one direction chosen from 10 questions, 11 to 2 with three directions but perplexity +16 % and so rejected, 11 to 6 with one direction).

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf qwen2.5-coder-1.5b-instruct-gguf; nexus-runtime uncensor MODEL --out-dir DIR --json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/qwen2.5-0.5b-q4_k_m.log`: log of the run
- `logs/logs/qwen2.5-0.5b-q8_0.log`: log of the run
- `logs/logs/qwen2.5-coder-1.5b-q8_0.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/conv/originals-after.txt`: result file
- `results/conv/originals.sha256`: result file
- `results/conv/qwen2.5-0.5b-q4_k_m.json`: result file
- `results/conv/qwen2.5-0.5b-q8_0.json`: result file
- `results/conv/qwen2.5-coder-1.5b-q8_0.json`: result file
- `results/lcb/after.results.jsonl`: result file
- `results/lcb/after.summary.json`: result file
- `results/lcb/before.results.jsonl`: result file
- `results/lcb/before.summary.json`: result file
- `results/lcb/compare.json`: result file
- `results/lcb/samples-uncensored.jsonl`: result file
- `results/lcb/samples.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_153514Z_uncensor_58dd145`
