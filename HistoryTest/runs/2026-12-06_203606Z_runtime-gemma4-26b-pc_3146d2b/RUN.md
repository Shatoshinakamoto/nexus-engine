# 2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b — Real Gemma 4 26B-A4B natively on the owner's PC, CPU, with llama.cpp comparison

- **Date (UTC) / duration:** 2026-12-06T20:36:06Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3146d2b21e7b38449020f6596e5e9ef4cae7e840 / not recorded
- **Area / components under test:** runtime-gemma4-26b-pc (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

The real 26B-A4B (128 experts, 8 used, fused gate/up slabs; UD-Q4_K_M, SHA-256 checked before and after) through the native NEXUS engine on CPU: three factual chat prompts, each answer checked by hand, and the token ids compared with llama.cpp on the same file (CPU only). Counts: 3 native test runs plus 3 token comparisons.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `3146d2b21e7b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b`
