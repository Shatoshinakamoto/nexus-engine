# 2026-12-12_131235Z_fourth-mode-caps_001c0d2 — Fourth-mode GPU cells on the RX 7900 XT, passing filters

- **Date (UTC) / duration:** 2026-12-12T13:12:35Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 001c0d2c1 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

FM-PC-GPU-1, GPU-2 without t4, grid_781, FM-PC-VI-15, FM-PC-XII-5 topics 0 to 3 and FM-PC-33 on real hardware.

## How it was run

Fresh run, committed code, one thread, adapter by name, event logs read after every step. Left out on purpose: deep_mcpnx_gpu_coexec_t4 (wasmi debug crash at this commit) and every test that uses the XII texture shader (does not compile at this commit: reserved word patch); those failures are recorded in 2026-12-12_125136Z_gpu_4173e44 and in the companion texture run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gpu_cells 35, vii 5, viii 4, grid_781 1, mesh_deep VI 5, deep_i_ii 10, XII col16 t0-t3 4, pcie_pc 3. Adapters listed: RX 7900 XT through Vulkan and DX12, plus Microsoft Basic Render Driver (software, not used). CAP-022 round trip p50 1.508 ms, p95 2.923, max 10.830; the valve chose the host route for all 32 cells and the device route never. No display, driver or WHEA event.

passed 67, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every selected test passed; exclusions are stated under how.

## How to reproduce

Check out commit `001c0d2c1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gpu-batch2.txt`: log of the run
- `logs/gpu1.log`: log of the run
- `logs/grid781.log`: log of the run
- `logs/i-ii.log`: log of the run
- `logs/pcie.log`: log of the run
- `logs/proxy-vii.log`: log of the run
- `logs/proxy-viii.log`: log of the run
- `logs/vi15.log`: log of the run
- `logs/xii5-t0-3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131235Z_fourth-mode-caps_001c0d2`
