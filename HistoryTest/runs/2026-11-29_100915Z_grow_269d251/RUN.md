# 2026-11-29_100915Z_grow_269d251 — Owner PC phase 1: Windows build, model scan, 14B MoE mix

- **Date (UTC) / duration:** 2026-11-29T10:09:15Z / not recorded
- **Requested by / task or thread:** Grow .nxm models to 600B
- **Commit / branch / PR:** 269d251fad5798e689e7f75f776ba8e657d2523b / #325
- **Area / components under test:** grow (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows build and grow tests; grow-scan of the owner's Ollama and LM Studio models; a 2-expert MoE of Qwen2.5-Coder-14B-Instruct and qwen2.5:14b plus a same-model control, checked with a greedy prompt in llama-server.

## How it was run

Remote Control on the owner's PC, worktree and outputs on A:; llama-server CPU-only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

build ok; 7 passed 0 failed; scan 63 models; mixed MoE answers 'nnnn' (fail); same-model control matches base (pass); perplexity not measured (no tool)

passed 7, failed 0, skipped 0.

## Failures and analysis

Mixed 14B MoE output is degenerate ('nnnn'). Under investigation in phase 2.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `269d251fad57` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-phase1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_100915Z_grow_269d251`
