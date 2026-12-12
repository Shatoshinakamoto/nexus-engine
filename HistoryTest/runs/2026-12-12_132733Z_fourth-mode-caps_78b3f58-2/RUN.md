# 2026-12-12_132733Z_fourth-mode-caps_78b3f58-2 — FM-PC-GPU-2 topic 4: gateway GPU cell after the wasmi update

- **Date (UTC) / duration:** 2026-12-12T13:27:33Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 78b3f5802 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

deep_mcpnx_gpu_coexec_t4, which crashed at 4173e448a.

## How it was run

Debug build, NEXUS_GPU_CELLS=1, RX 7900 XT.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 of 1 passes, no display events.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The test passed.

## How to reproduce

Check out commit `78b3f5802` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gpu-batch4.txt`: log of the run
- `logs/proxy-t4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132733Z_fourth-mode-caps_78b3f58-2`
