# 2026-12-13_095821Z_lcb-focus_2226c75 — ACC-5 Focus entropy cap (NEXUS_SAMPLER_ENTROPY_CAP=1.0) on 80 LCB easy problems

- **Date (UTC) / duration:** 2026-12-13T09:58:21Z / 0.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2226c757 / not recorded
- **Area / components under test:** lcb-focus (eval test)
- **Machine:** cloud container

## What was tested and why

ACC-5 retest of arena EXP-M5 'Focus' (entropy-targeted temperature) for accuracy, owner rule 2026-12-13 (Speed/Accuracy/Usage).

## How it was run

Runtime at 2226c757 with NEXUS_SAMPLER_ENTROPY_CAP=1.0, Qwen2.5-Coder-1.5B Q4_K_M, set80 (LCB v6 easy 40 seed 1 + v5 easy 40 seed 2), T=0.8 seed 100 n=3 max 1000, same as plain samples s15/s15p in run 2026-12-13_085028Z_lcb-accuracy_ce82c54. Off-check: cap unset reproduced s15 for problem 3704 x3 token for token. Declared setting in DECLARED.md before scoring. Best-of-4 = greedy g15 + 3 focus samples, public tests pick.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Per-sample pass@1 (240 paired): plain 21.25% -> Focus 13.75%, -7.5 pts CI [-12.08, -3.33]. Best-of-4: 42.5% -> 31.25%, -11.25 CI [-18.75, -5.0] (still +17.5 over greedy). Speed: 2,769 s vs 3,029 s plain for 240 samples (-9%). Usage: 25,344 vs 25,824 completion tokens (-2%).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Gate not met: Focus lowers accuracy on both metrics with intervals below 0.

## Verdict: fail

The command ended with exit code 0.

## How to reproduce

NEXUS_SAMPLER_ENTROPY_CAP=1.0 nexus-runtime serve --models-dir DIR --port 11502; python3 -I scripts/lcb/nexus_lcb.py gen --problems set80.jsonl --out f15.jsonl --endpoint http://127.0.0.1:11502 --model qwen2.5-coder-1.5b-instruct-q4_k_m --n 3 --temperature 0.8 --seed 100 --max-tokens 1000; then eval/compare/bestof as in artifacts score.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run.sh`: other evidence
- `artifacts/score.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/DECLARED.md`: result file
- `results/res/bf15-eval.jsonl`: result file
- `results/res/bf15-stats.json`: result file
- `results/res/bf15.jsonl`: result file
- `results/res/compare-b15-vs-bf15.json`: result file
- `results/res/compare-g15-vs-bf15.json`: result file
- `results/res/compare-samp-vs-f15.json`: result file
- `results/res/f15-eval.jsonl`: result file
- `results/res/f15.jsonl`: result file
- `results/res/offcheck.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095821Z_lcb-focus_2226c75`
