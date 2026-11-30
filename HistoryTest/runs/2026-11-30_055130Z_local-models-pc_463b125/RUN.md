# 2026-11-30_055130Z_local-models-pc_463b125 — Owner's installed models on 463b125d: Granite 4, Gemma 4, GLM and the fuse pass

- **Date (UTC) / duration:** 2026-11-30T05:51:30Z / 17400.0 s
- **Requested by / task or thread:** Replace mock features with real ones
- **Commit / branch / PR:** 463b125d / not recorded
- **Area / components under test:** local-models-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-run of the installed-model test after PRs 330 to 332 (Granite 4 hybrid, Gemma 4, GLM-4, cloud-model detection).

## How it was run

live_local_models.py with --scan-ollama, the 20 LM Studio GGUFs passed with --convert/--name (Phi-4-reasoning-plus left out), --max-gib 13, --tmp A:\nexus-tests\out, --fuse llama3.1:latest hermes3:8b; raw lines on the PC at A:\nexus-tests\run4-stdout.txt; results/pc-report.md is the per-model summary.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

137 checks, 22 failed, 290 min. granite4:3b, granite-4.0-h-tiny, gemma4:12b (+ uncensored builds, flash-onyx), GLM-4.6V-Flash, gpt-oss-20b MXFP4 (LM Studio) and 18 more answer Paris. Fuse F01 completed (cosine 0.998 to both parents) and the fused .nxm answers Paris. gpt-oss:120b-cloud now detected as cloud; --scan-ollama no longer crashes.

passed 115, failed 22, skipped not counted; duration 17400.0 s.

## Failures and analysis

gemma-3-4b .nxm: 422 digest mismatch on global_merkle_root after a successful convert (passed on 1277412; other jobs were writing to A: at the time; under investigation in the next run). Embedding models pass the check but print garbage (refused since PR 333). Unsupported at this commit, several fixed in PR 333: vision towers, Ollama legacy gpt-oss, granite-code biases; still open: BERT embedders, LFM2.5, DeepSeek MLA, Qwen3.5, laya, embeddinggemma-2.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `463b125d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc-report.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_055130Z_local-models-pc_463b125`
