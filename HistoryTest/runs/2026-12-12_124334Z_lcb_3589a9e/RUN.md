# 2026-12-12_124334Z_lcb_3589a9e — LiveCodeBench smoke (v6 easy 20, seed 1): Qwen2.5-Coder-1.5B Q4_K_M on native NEXUS runtime

- **Date (UTC) / duration:** 2026-12-12T12:43:34Z / not recorded
- **Requested by / task or thread:** thread: Design the new database LLM architecture (LCB-2)
- **Commit / branch / PR:** 3589a9e9 / not recorded (test harness at c431b39e)
- **Area / components under test:** lcb (eval test)
- **Machine:** cloud container

## What was tested and why

First run of the new main test method (owner rule 2026-12-12: LiveCodeBench-style scoring for all model tests). Checks the harness end to end on the native NEXUS runtime: fetch, select, generate through /v1/chat/completions, sandboxed grading against private tests, pass@1 with a Wilson interval.

## How it was run

nexus_lcb.py select --release test6.jsonl --difficulty easy --count 20 --seed 1; gen --base-url http://127.0.0.1:11500 --model qwen2.5-coder-1.5b-instruct-q4_k_m --n 1 --temperature 0.2 --max-tokens 1024 (LCB generic system prompt and user prompt verbatim); eval (each test in its own sandboxed process, 6 s timeout); score --k 1. Scripts byte-identical to commit c431b39e.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 = 25.0 % (5/20), Wilson 95 % interval 11.2-46.9 %. AtCoder 4/12, LeetCode 1/8. All 20 generations finished with stop. 2 of 20 answers were the prompt's '# YOUR CODE HERE' template echoed back (counted as fails, as LCB does). Grader spot-check: failures inspected by hand were real wrong answers (e.g. 3704 loops one index too far).

passed 5, failed 15, skipped not counted.

## Failures and analysis

15 problems fail: 14 wrong answer (2 of them template echoes) and 1 runtime IndexError. These are model failures, not harness failures.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I scripts/lcb/nexus_lcb.py fetch (release v6); select as above; start nexus-runtime serve with the same GGUF; gen/eval/score as above. Expect about 5/20 within sampling noise (temperature 0.2).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gen.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/output/coder15-easy20-samples.jsonl`: finished project after the run
- `results/coder15-easy20-results.jsonl`: result file
- `results/coder15-easy20-score.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124334Z_lcb_3589a9e`
