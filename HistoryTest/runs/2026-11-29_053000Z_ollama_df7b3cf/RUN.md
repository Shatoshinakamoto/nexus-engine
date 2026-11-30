# 2026-11-29_053000Z_ollama_df7b3cf — Sliced SLERP fuse of a 36.6B local pair, served by llama.cpp

- **Date (UTC) / duration:** 2026-11-29T05:30:00Z / not recorded
- **Requested by / task or thread:** Big-model 600B .nxm thread
- **Commit / branch / PR:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Area / components under test:** ollama (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Streaming SLERP fuse of two same-architecture local MoE models (one Ollama, one LM Studio), then generation from the fused GGUF and from a parent.

## How it was run

slice-fuse --method slerp --t 0.5 --out-type q8_0 --workers 12; llama-server (LM Studio build) -ngl 0 at temperature 0 with two prompts

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\runs\fuse-36b (owner PC)` on 2026-11-30T03:54:06Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

820 tensors, 9m20s, 1.1 GB peak RAM, cosine to parents 0.9997, quant cosine >= 0.99994; fused model answered 17x23=391 and the primary colours; parent behaves the same

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

attempt 1 output crashed llama.cpp (2-D F32 expert biases re-quantized, F3, fixed); parent baseline needed --device none (Vulkan ErrorDeviceLost)

## Verdict: pass

fixed output loads and answers correctly

## How to reproduce

docs/qa/real-run/w8-600b.md items 11-12

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fuse/logs__fuse-36b-attempt1.log`: log of the run
- `logs/fuse/logs__fuse-36b.log`: log of the run
- `logs/fuse/runs__fuse-36b__report-attempt1.json`: log of the run
- `logs/fuse/runs__fuse-36b__report.json`: log of the run
- `logs/fuse/runs__fuse-36b__serve__chat-fused.jsonl`: log of the run
- `logs/fuse/runs__fuse-36b__serve__chat-parentA-retry.jsonl`: log of the run
- `logs/fuse/runs__fuse-36b__serve__server.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_053000Z_ollama_df7b3cf`
