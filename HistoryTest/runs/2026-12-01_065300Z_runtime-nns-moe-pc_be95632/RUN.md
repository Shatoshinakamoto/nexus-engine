# 2026-12-01_065300Z_runtime-nns-moe-pc_be95632 — NNS-2 / NNS-3 on Qwen3-Coder-30B-A3B (owner's PC)

- **Date (UTC) / duration:** 2026-12-01T06:53:00Z / 3115.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** be956323f9536c12fb0ec7bc52fc64e0cb0e1803 / not recorded
- **Area / components under test:** runtime-nns-moe-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Gate inside MoE experts (NNS-2) and expert mass (NNS-3) on a model whose time is dominated by experts (128 experts, top-8).

## How it was run

Owner's PC (Ryzen 9 5900X, 96 GiB, Windows 11), detached worktree and target on A:. Ollama GGUF loaded directly (Q4_K_M class, 18.6 GB). 199-token passage, one pass per row, gated rows warmed once.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 13.33 ppl, 1247 ms/token, 6.25 % experts (8 of 128); mass 0.9: 12.52, 1052 ms, 5.4 %; 0.8: 12.95, 747 ms (-40 %), 4.5 %; 0.7: 14.48 (+8.6 %), 592 ms (-53 %), 3.7 %. sdown=0.5: 13.11, 979 ms (-22 %); sffn 0.75/0.6/0.5: 13.53/13.17/13.50, no speed-up; copies reached the 6 GiB cap.

passed 1, failed 0, skipped 0; duration 3115.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

set NEXUS_NNS_MOE_MODEL=<gguf> && cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_qwen3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc_qwen3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_065300Z_runtime-nns-moe-pc_be95632`
