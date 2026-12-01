# 2026-12-01_112700Z_runtime-nns-moe-pc_babcc61 — Qwen3-Coder-30B-A3B expert mass over 1,024 WikiText-2 tokens (PC, re-run)

- **Date (UTC) / duration:** 2026-12-01T11:27:00Z / 6180.0 s
- **Requested by / task or thread:** NNS-3 longer-text expert mass
- **Commit / branch / PR:** babcc61d406d68321015351a203a6a175188145b / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-moe-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-run of the partial 2026-12-01_101500Z run after memory was free: does expert mass 0.8 hold up on 1,024 tokens of a large MoE model.

## How it was run

Detached worktree on A: at babcc61d; cargo test --release -p nexus-runtime --test nns_moe real_moe_model_gate_table -- --exact --nocapture with NEXUS_NNS_MOE_MODEL (Qwen3-Coder-30B-A3B GGUF, direct load), NEXUS_NNS_EVAL_FILE (WikiText-2 test, SHA-256 477569f2...), NEXUS_NNS_EVAL_TOKENS=1024, NEXUS_NNS_MOE_ROWS=mass. A first launch with --ignored ran 0 tests (the test is not #[ignore]) and was discarded. Peak commit 66.3 GB of 170.1 GB.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 6.893 ppl 1441 ms/token; mass 0.95 6.872 / 1321 / 6.1 % experts; 0.9 6.870 / 1037 / 5.4 %; 0.8 6.877 / 1219 / 4.5 %; 0.7 6.911 (+0.3 %) / 610 (2.4x faster) / 3.6 %. Test time 6,178 s.

passed 1, failed 0, skipped not counted; duration 6180.0 s.

## Failures and analysis

Timings are noisy: another build was compiling on the PC at the start, off was slower than in the earlier run (1257 ms) and 0.8 was slower than 0.9. Perplexity differences under about 0.5 % are within noise for 1,024 tokens.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `babcc61d406d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-mass-1024-b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_112700Z_runtime-nns-moe-pc_babcc61`
