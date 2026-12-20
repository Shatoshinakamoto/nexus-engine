# 2026-12-20_082129Z_fourth-mode-gpu_b75f42d — FM-PC-GPU-0/1/2/3 on the RX 7900 XT

- **Date (UTC) / duration:** 2026-12-20T08:21:29Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b75f42dfec92a81fe3ed648bda35da1b24d1eebf / not recorded
- **Area / components under test:** fourth-mode-gpu (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Adapter listing, 35 fourth-mode GPU cells and 10 gpu_coexec proxy tests on Windows after the per-backend listing fix.

## How it was run

cargo test --ignored --test-threads=1, NEXUS_GPU_CELLS=1, NEXUS_GPU_ADAPTER=RX 7900; System log watched.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

GPU-0 lists the 7900 XT and RX 580 on Vulkan and DX12. GPU-1 35/35, GPU-2 10/10, GPU-3 negative refuses. 0 display events.

passed 47, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All GPU checks pass on the owner's PC.

## How to reproduce

Check out commit `b75f42dfec92` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fm-gpu-pass.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_082129Z_fourth-mode-gpu_b75f42d`
