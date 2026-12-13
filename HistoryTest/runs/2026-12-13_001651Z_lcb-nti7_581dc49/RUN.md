# 2026-12-13_001651Z_lcb-nti7_581dc49 — NTI-7 say-less study: LCB v6 easy 40, Qwen2.5-Coder-1.5B Q4_K_M native, normal vs terse instruction

- **Date (UTC) / duration:** 2026-12-13T00:16:51Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 581dc4943bb2e3d3fa3ecb087599939c69ebf1fe / not recorded (test harness at 8188d3d6)
- **Area / components under test:** lcb-nti7 (eval test)
- **Machine:** cloud container

## What was tested and why

Does one 'say less' system line cut output tokens >=25% with no pass loss (row NTI-7)? LiveCodeBench-style scoring (owner rule).

## How it was run

nexus_lcb.py select --release test6.jsonl (sha256 bb4c364f...) --difficulty easy --count 40 --seed 1; gen twice on nexus-runtime serve, temperature 0, max-tokens 2000, terse arm adds --extra-instruction 'Say less: reply with only the code block, with no explanation before or after it and no comments or example runs.'; eval in the unshare -rn sandbox; compare with 2000 bootstrap.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

normal 6/40 (15.0%), 3,231 completion tokens (median 83.5). terse 10/40 (25.0%), 3,088 completion tokens: 4.4% fewer, gate needs 25%. Pass delta +10 points, 95% CI [2.5, 20]. Terse fixed 4 problems and broke none. Normal arm echoed the '# YOUR CODE HERE' placeholder 8 times, terse 0 times.

passed 10, failed 30, skipped not counted.

## Failures and analysis

Token gate not met: this model already answers with only a code block at temperature 0, so there is little to cut. The pass gain comes from removing placeholder echoes on stdin problems, not from shorter answers.

## Verdict: fail

No reason recorded.

## How to reproduce

See How; problems file not archived (dataset), rebuild with the select command.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/compare.json`: result file
- `results/normal-eval.jsonl`: result file
- `results/normal-score.json`: result file
- `results/normal.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/terse-eval.jsonl`: result file
- `results/terse-score.json`: result file
- `results/terse.jsonl`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_001651Z_lcb-nti7_581dc49`
