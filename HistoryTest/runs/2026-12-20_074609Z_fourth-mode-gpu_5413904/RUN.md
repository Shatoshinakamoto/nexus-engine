# 2026-12-20_074609Z_fourth-mode-gpu_5413904 — FM-PC-GPU-1/2/3 on Windows: no adapter found by gpu_safety

- **Date (UTC) / duration:** 2026-12-20T07:46:09Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5413904ec6537ecb4af1bf636d6fb709e095bfc0 / not recorded
- **Area / components under test:** fourth-mode-gpu (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Fourth-mode GPU cells and gpu_coexec on the RX 7900 XT.

## How it was run

cargo test --ignored --test-threads=1 with NEXUS_GPU_CELLS=1, NEXUS_GPU_ADAPTER=7900; negative check without the consent variable.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Negative check passes. GPU-1 0/35 and GPU-2 all fail with no hardware GPU adapter, although vulkaninfo lists both discrete GPUs. No GPU work ran; no display events.

passed 1, failed 2, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

Cells cannot reach the GPU.

## How to reproduce

Check out commit `5413904ec653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fm-gpu-summary.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_074609Z_fourth-mode-gpu_5413904`
