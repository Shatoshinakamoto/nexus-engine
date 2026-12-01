# 2026-12-01_074500Z_runtime-nns-moe-pc_be95632 — NNS-2 / NNS-3 on gpt-oss-20b (owner's PC)

- **Date (UTC) / duration:** 2026-12-01T07:45:00Z / 1164.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** be956323f9536c12fb0ec7bc52fc64e0cb0e1803 / not recorded
- **Area / components under test:** runtime-nns-moe-pc (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Same table on gpt-oss-20b (32 experts, top-4, MXFP4 experts).

## How it was run

Owner's PC, detached worktree and target on A:. Ollama GGUF loaded directly (13.8 GB). 199-token passage, one pass per row.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 12.40 ppl, 363 ms/token, 12.5 % experts; mass 0.8: 13.23 (+6.6 %), 334 ms (-8 %), 10.1 %; 0.7: 13.18, 345 ms, 9.1 %; sffn and sdown: no speed-up (sffn=0.6 307 ms single-pass outlier), +0.8 % to +15 % ppl.

passed 1, failed 0, skipped 0; duration 1164.0 s.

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
- `logs/pc_gptoss.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc_gptoss.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_074500Z_runtime-nns-moe-pc_be95632`
