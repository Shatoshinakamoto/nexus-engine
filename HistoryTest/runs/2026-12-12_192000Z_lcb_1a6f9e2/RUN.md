# 2026-12-12_192000Z_lcb_1a6f9e2 — LiveCodeBench smoke (v6 easy 20, seed 1): Gemma 3n E2B Q8_0 on native NEXUS runtime after the SentencePiece tokenizer fi

- **Date (UTC) / duration:** 2026-12-12T19:20:00Z / not recorded
- **Requested by / task or thread:** PRC-21b Gemma 3n audio thread
- **Commit / branch / PR:** 1a6f9e293b4d059412c88dcc9cc8810a1d9baa2d / not recorded (test harness at c1b6c43202677cf20c35a54d1058435dac8a1a21)
- **Area / components under test:** lcb (eval test)
- **Machine:** cloud container

## What was tested and why

Same set and settings as run 2026-12-12_181500Z_lcb_a206420, with the binary that tokenizes Gemma GGUFs by SentencePiece merges (1a6f9e29), to see whether the fix moves the score.

## How it was run

nexus-runtime built at 1a6f9e29 serving ggml-org/gemma-3n-E2B-it-GGUF Q8_0 directly; nexus_lcb.py gen --n 1 --temperature 0.2 --max-tokens 1024, eval, score --k 1 on the same smoke.jsonl (test6.jsonl sha256 bb4c364f..., easy 20 seed 1).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 12/20 = 60.0 % (Wilson 95 % 38.7-78.1), the same score as before the fix. Two problems swapped: 3753 now passes, abc394_a now fails. At temperature 0.2 with one sample, a one-problem swap is within sampling noise; the fix is a correctness fix (token ids now equal the reference tokenizer), not a score change on this set.

passed 12, failed 8, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `1a6f9e293b4d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/lcbarch2/g3n-easy20-results.jsonl`: result file
- `results/lcbarch2/g3n-easy20-samples.jsonl`: result file
- `results/lcbarch2/g3n-easy20-score.json`: result file
- `results/lcbarch2/gen-eval.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192000Z_lcb_1a6f9e2`
