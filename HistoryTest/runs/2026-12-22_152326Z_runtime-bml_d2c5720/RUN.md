# 2026-12-22_152326Z_runtime-bml_d2c5720 — BML-11: two earlier runs of the real-model tests, with the failures that led to fixes

- **Date (UTC) / duration:** 2026-12-22T15:23:26Z / 1591.0 s
- **Requested by / task or thread:** BML-11 thinking cap
- **Commit / branch / PR:** d2c57206c / main
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

The thinking cap (nexus_max_think_tokens) on a real reasoning model, through the library and over HTTP. These are the first two runs, kept because three checks failed.

## How it was run

cargo test --release -p nexus-runtime --test mpx_think with NEXUS_REAL_THINK_MODEL = Qwen3-0.6B-Q8_0.gguf, greedy, 4 vCPU. Log 1 is from tree c526d6a80, log 2 from tree d2c57206c.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Run 1: 4 passed, 2 failed (714 s). Run 2: 5 passed, 1 failed (877 s). What passed in run 2 holds for the final code, because the engine and the session code did not change afterwards: without a cap the model was still thinking after 767 tokens and gave no answer; cap 383 closed the block at 383 and a 369-character answer followed; cap 16 closed it at 16 and the model went on reasoning in the answer (1,997 characters); a minimum and a cap of 233 on a question that takes 217 thinking tokens by itself gave 233 tokens, one Wait cue and one cap; think-longer budgets 0, 256 and 512 gave 3, 3 and 3 right answers of 6, as in the MPX-7 run of 2026-12-05.

passed 9, failed 3, skipped 0; duration 1591.0 s.

## Failures and analysis

Run 1, HTTP test: product fault. A reply that is not streamed, and a tool turn, had no nexus_think report. Fixed in 7d5d1f5d8. Run 1, library test: test setup. The question for the combined minimum and cap never finished thinking by itself, so the minimum had nothing to do; another question is used now. Run 2, HTTP test: test setup. The test expected a capped block on /api/generate too. That route takes a raw prompt without a chat template, so the model opened no thinking block and nothing was capped. The test and the feature page were corrected in 717839c0b.

## Verdict: fail

Three checks failed. The final run is the record of the same day for commit f5111579c.

## How to reproduce

NEXUS_REAL_THINK_MODEL=<Qwen3-0.6B-Q8_0.gguf> cargo test --release -p nexus-runtime --test mpx_think -- --nocapture --test-threads 1, at the trees named above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/earlier/1_real_model_tree_c526d6a80.log`: log of the run
- `logs/earlier/2_real_model_tree_d2c57206c.log`: log of the run
- `logs/earlier/2_release_build_tree_d2c57206c.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_152326Z_runtime-bml_d2c5720`
