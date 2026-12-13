# 2026-12-13_015748Z_lcb-nti111_89522d2 — NTI-111 held-out check: say-less line on LCB v5 easy 40 (seed 2), Qwen2.5-Coder-1.5B and SmolLM2-1.7B, native runtime

- **Date (UTC) / duration:** 2026-12-13T01:57:48Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 89522d24769116037d5d46df8692e0acc827fd8b / not recorded (test harness at 44ed2591)
- **Area / components under test:** lcb-nti111 (eval test)
- **Machine:** cloud container

## What was tested and why

Row NTI-111 gate: a held-out LCB set plus a second model must confirm NTI-7's pass gain from the answer-only line, with no loss.

## How it was run

nexus_lcb.py fetch test5.jsonl (sha256 7f77571c...); select --difficulty easy --count 40 --seed 2 (no overlap with the NTI-7 set); gen per model, normal vs --extra-instruction (same line as NTI-7), temperature 0, max-tokens 1000; eval in the unshare -rn sandbox; compare with 2000 bootstrap. SmolLM2-1.7B-Instruct Q4_K_M GGUF (Apache-2.0) from HuggingFaceTB, sha256 decd2598...4f33 checked.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Qwen2.5-Coder-1.5B: normal 5/40, line 4/40 (delta -2.5 points, CI [-10, +5]); placeholder echoes 4 -> 0; output tokens 4,254 -> 3,601 (-15%). SmolLM2-1.7B: normal 2/40, line 4/40 (+5 points, CI [-5, +15]); echoes 16 -> 6, but 5 line answers had no code block; output tokens 3,571 -> 4,494 (+26%). Pooled 7/80 -> 8/80.

passed 8, failed 72, skipped not counted.

## Failures and analysis

Gate not met: the first model loses a pass (fixed 1 echo problem, broke 2 others), neither change is outside its confidence interval. The line does reliably cut placeholder echoes.

## Verdict: fail

No reason recorded.

## How to reproduce

See How; problem file rebuilt with the select command (dataset not archived).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/qwen2.5-coder-1.5b-instruct-q4_k_m-compare.json`: result file
- `results/res/qwen2.5-coder-1.5b-instruct-q4_k_m-line-eval.jsonl`: result file
- `results/res/qwen2.5-coder-1.5b-instruct-q4_k_m-line.jsonl`: result file
- `results/res/qwen2.5-coder-1.5b-instruct-q4_k_m-normal-eval.jsonl`: result file
- `results/res/qwen2.5-coder-1.5b-instruct-q4_k_m-normal.jsonl`: result file
- `results/res/smollm2-1.7b-instruct-q4_k_m-compare.json`: result file
- `results/res/smollm2-1.7b-instruct-q4_k_m-line-eval.jsonl`: result file
- `results/res/smollm2-1.7b-instruct-q4_k_m-line.jsonl`: result file
- `results/res/smollm2-1.7b-instruct-q4_k_m-normal-eval.jsonl`: result file
- `results/res/smollm2-1.7b-instruct-q4_k_m-normal.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_015748Z_lcb-nti111_89522d2`
