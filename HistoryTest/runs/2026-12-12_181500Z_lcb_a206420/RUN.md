# 2026-12-12_181500Z_lcb_a206420 — LiveCodeBench smoke (v6 easy 20, seed 1): Gemma 3n E2B Q8_0 on native NEXUS runtime (before the Gemma tokenizer fix)

- **Date (UTC) / duration:** 2026-12-12T18:15:00Z / not recorded
- **Requested by / task or thread:** PRC-21b Gemma 3n audio thread
- **Commit / branch / PR:** a2064205088637293de7ac10ff08ef3a96262c33 / not recorded (test harness at c1b6c43202677cf20c35a54d1058435dac8a1a21)
- **Area / components under test:** lcb (eval test)
- **Machine:** cloud container

## What was tested and why

Main test method (owner rule 2026-12-12) on the newly native Gemma 3n text graph: LCB v6 smoke set through nexus-runtime serve /v1/chat/completions, sandboxed grading.

## How it was run

nexus-runtime built at a2064205 serving ggml-org/gemma-3n-E2B-it-GGUF Q8_0 (fetch id gemma-3n-e2b-it-gguf) directly; nexus_lcb.py gen --n 1 --temperature 0.2 --max-tokens 1024, eval, score --k 1 on smoke.jsonl (test6.jsonl sha256 bb4c364f..., select easy 20 seed 1). This binary still tokenized Gemma GGUFs by greedy longest match (fixed in 1a6f9e29), so prompts were tokenized slightly differently from SentencePiece.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 12/20 = 60.0 % (Wilson 95 % 38.7-78.1). Failures: 8 (wrong answer / runtime error). ~90-190 s per problem on 4 shared cloud cores. For comparison, Qwen2.5-Coder-1.5B Q4_K_M scored 5/20 on the same set (run 124334Z). v6 problems are from 2025-01..04; Gemma 3n was released 2025-06, so contamination cannot be ruled out.

passed 12, failed 8, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a20642050886` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/lcbarch1/g3n-easy20-results.jsonl`: result file
- `results/lcbarch1/g3n-easy20-samples.jsonl`: result file
- `results/lcbarch1/g3n-easy20-score.json`: result file
- `results/lcbarch1/gen-eval.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_181500Z_lcb_a206420`
