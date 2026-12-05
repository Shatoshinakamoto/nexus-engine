# 2026-12-02_094811Z_gpu-backends-pc_aa2ee2f — PC rerun: 7900 XT DX12 standard pass; RX 580 Vulkan fails on both backends (driver), crash fix confirmed

- **Date (UTC) / duration:** 2026-12-02T09:48:11Z / not recorded
- **Requested by / task or thread:** multi-GPU plan thread (MDC-19)
- **Commit / branch / PR:** aa2ee2f / 457
- **Area / components under test:** gpu-backends-pc (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Owner asked for the 7900 XT DirectX 12 run, then RX 580 reruns until its bug is resolved. Checks the device-lost crash fix (aa2ee2f) and DX12 parity/timing.

## How it was run

Worktree at aa2ee2f on the PC A: drive; cargo test and release build with --features cubecl-wgpu; nexus-gpu-bench run --yes-use-gpu --backend cubecl-wgpu --device 2 --preset standard; then --device 1 --preset small --iterations 5 for cubecl-wgpu and wgpu one at a time; event log and video controller check.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7900 XT DX12: 6 of 6 cases pass (max rel err 1.7e-6); q8 medians 410/444/568/1096 us vs CPU 1558/4189/4217/11938 us. RX 580 Vulkan: 0 of 1 on each backend, device lost/poisoned before any kernel; bench exits 1 cleanly. 10 of 10 unit tests pass. No display-driver events.

passed 17, failed 2, skipped not counted.

## Failures and analysis

RX 580 Vulkan device unusable on wgpu 0.20 and wgpu 30 (driver reports fault); likely the older 31.x AMD driver branch. Not a NEXUS code fault.

## Verdict: partial

No reason recorded.

## How to reproduce

See docs/commands/nexus-gpu-bench.md; same commands as How on a Windows PC with both cards.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/device-report.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_094811Z_gpu-backends-pc_aa2ee2f`
