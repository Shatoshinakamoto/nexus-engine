# 2026-12-20_073144Z_basalt-kv-mtp_1a1bbb0 — BSL-16 KV fidelity at 4K and BSL-3 drafting counters

- **Date (UTC) / duration:** 2026-12-20T07:31:44Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a1bbb08ab956a744ee538b150cc2daf032a9734 / not recorded
- **Area / components under test:** basalt-kv-mtp (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

bsl16_kv_fidelity on 1.5B and 7B (4096-token prefix, 128 steps); speculative counters per MTP policy on Qwen3.5-0.8B.

## How it was run

Examples and nexus-runtime run --json, 3 prompts x 400 tokens per row.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

KV: top1 1.000 for f16, int8c and k8v5 on both models; p99 KL 1.5B int8c 0.0048, k8v5 0.0145; 7B int8c 0.00098, k8v5 0.0016; sizes 0.26x and 0.23x of f32. Drafting: fixed k=3 always drafts 3 (acceptance 54-70%); chance with draft 6 drafts 2.1-2.8 per round (acceptance 80-95%), so it drafts shorter, better windows rather than longer ones.

passed 10, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Measured on the owner's PC.

## How to reproduce

Check out commit `1a1bbb08ab95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/followups.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_073144Z_basalt-kv-mtp_1a1bbb0`
