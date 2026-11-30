# 2026-11-29_204144Z_local-models-pc_9966fb5 — Owner's installed models on 9966fb57 (A: drive filled mid-run)

- **Date (UTC) / duration:** 2026-11-29T20:41:44Z / 10680.0 s
- **Requested by / task or thread:** Replace mock features with real ones
- **Commit / branch / PR:** 9966fb57 / not recorded
- **Area / components under test:** local-models-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Every installed Ollama and LM Studio model on the owner's PC converted to .nxm by the runtime convert job and asked one question, plus a llama3.1 + hermes3 fuse.

## How it was run

tests/real/production/live_local_models.py <nexus-runtime> --scan-ollama --scan-lmstudio --tmp A:\nexus-tests --max-gib 13 --fuse llama3.1 hermes3:8b, from a detached worktree on A:. The raw JSON lines stayed on the PC (A:\nexus-tests\run3-stdout.txt); results/pc-report.md is the per-model summary sent back from the PC.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

113 checks, 46 failed. Passed: deepseek-coder-7b, codellama:13b-instruct, codestral x2, deepseek-r1:7b. 22 conversions and the fuse failed with os error 112 (A: full), so they tell nothing about the code; the remaining failures are unsupported families (listed in pc-report.md).

passed 67, failed 46, skipped not counted; duration 10680.0 s.

## Failures and analysis

22 disk-full results are invalid as model results. Unsupported: LFM2.5 shortconv, Gemma 4 layer_output_scale (fixed later in PR 330), vision tensors, DeepSeek MLA, Ollama legacy gpt-oss, biased MLPs, BERT embedding models, Qwen3.5 fused qkv, granitehybrid (fixed in PR 330).

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `9966fb57` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc-report.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_204144Z_local-models-pc_9966fb5`
