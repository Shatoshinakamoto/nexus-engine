# 2026-12-12_132733Z_fourth-mode-caps_78b3f58 — FM-PC-XII-3 to 6 official rerun on the RX 7900 XT

- **Date (UTC) / duration:** 2026-12-12T13:27:33Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 78b3f5802 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Domain XII GPU tests after the WGSL reserved-word fix.

## How it was run

Committed code at 78b3f5802, NEXUS_GPU_CELLS=1, adapter by name, one thread, event logs read after every step.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

XII-3 cap470 1, XII-4 ext_t7 9 and deep_t4 8, XII-5 col16 t0 to t4 5. 23 of 23 pass. No display, driver or WHEA event.

passed 23, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All selected tests passed on committed code.

## How to reproduce

Check out commit `78b3f5802` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gpu-batch4.txt`: log of the run
- `logs/xii3.err`: log of the run
- `logs/xii3.log`: log of the run
- `logs/xii4-deep.log`: log of the run
- `logs/xii4-ext.log`: log of the run
- `logs/xii5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132733Z_fourth-mode-caps_78b3f58`
