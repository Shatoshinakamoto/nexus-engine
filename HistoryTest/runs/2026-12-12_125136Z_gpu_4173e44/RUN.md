# 2026-12-12_125136Z_gpu_4173e44 — FM-PC-GPU-1..3 and FM-PC-33 grid_781 on the RX 7900 XT

- **Date (UTC) / duration:** 2026-12-12T12:51:36Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 4173e448a / not recorded
- **Area / components under test:** gpu (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Fourth-mode GPU co-execution cells and the WebGPU page pool on the display GPU, with consent and safety checks.

## How it was run

Adapter picked by name; one thread; per-step time limit; System and Application logs read after each step.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

FM-PC-GPU-1: 35 of 35. FM-PC-GPU-2: 9 of 10 in the stock debug build (5 of Domain VII, 4 of Domain VIII). grid_781: 1 of 1. Negative check without NEXUS_GPU_CELLS refused with the owner's-yes error, as required. One cell also passed with NEXUS_GPU_ADAPTER=0 and =1; Windows lists only the RX 7900 XT as present, so both indexes are taken to be that card through two APIs (names not printed). No display reset, driver or WHEA event. deep_i_ii has no ignored GPU cells at this commit (0 run).

passed 45, failed 1, skipped 0.

## Failures and analysis

deep_mcpnx_gpu_coexec_t4 (WASI sandbox topic): process access violation 0xC0000005. It crashes the same with GPU consent off, so it is not a GPU fault; same wasmi debug-build fault as fourth_mode_mcp_nx_more_caps. It passes with wasmi opt-level 1, see the companion run.

## Verdict: partial

All GPU work passed; one cell blocked by a non-GPU crash in the stock debug build.

## How to reproduce

Check out commit `4173e448a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/adapter0.log`: log of the run
- `logs/adapter1.log`: log of the run
- `logs/driver.txt`: log of the run
- `logs/driver2.txt`: log of the run
- `logs/gpu1.log`: log of the run
- `logs/grid781.log`: log of the run
- `logs/neg.log`: log of the run
- `logs/proxy-vii.log`: log of the run
- `logs/proxy-viii-b.log`: log of the run
- `logs/proxy-viii.log`: log of the run
- `logs/t4-noconsent.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_125136Z_gpu_4173e44`
