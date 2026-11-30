# 2026-11-29_070047Z_local-models-pc_5ac7259 — Windows PC: convert and fuse the owner's installed Ollama / LM Studio models

- **Date (UTC) / duration:** 2026-11-29T07:00:47Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5ac725988bcb747bb2223f88388322be7ff75e58 / claude/project-thread-yvsmdq
- **Area / components under test:** local-models-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Convert 8 installed models of different architectures to .nxm and chat; fuse 3 same-architecture pairs (up to 12B) and convert/chat the results

## How it was run

live_local_models.py with hard links on the blobs' drive; policy q8_0; linear 0.5/0.5 fuse

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

28/34: llama, qwen2, qwen3 convert+chat; all 3 fuses complete (cosine >= 0.9966), 2 of them chat; failures are architecture gaps (phi3 fused QKV, gemma3/4 extra norms, MXFP4, granite hybrid) and the convert job hides the real error

passed 28, failed 6, skipped not counted.

## Failures and analysis

C03c granite chat 500; C04b phi3, C05b gemma3, C07b gemma4, C08b gpt-oss MXFP4, F03-nxmb gemma4 fuse convert

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `5ac725988bcb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_local.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_070047Z_local-models-pc_5ac7259`
