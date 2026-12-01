# 2026-12-01_152447Z_desktop-mpi-window_ae05175 — MPI-12 Add to answer in the real NEXUS Desktop window on Windows: pass (run 4b)

- **Date (UTC) / duration:** 2026-12-01T15:24:47Z / not recorded
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** ae05175980e2548046e8b39697e2402195bd7969 / not recorded
- **Area / components under test:** desktop-mpi-window (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

MPI-12 in the real Tauri/WebView2 window on the owner's PC after #429 (no 30 s stream cut) and #432 (injection waits for the runtime session).

## How it was run

Detached worktree of ae05175 on A:; release proxy+runtime and debug claude-rust built in run 4; node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --mpi-only --model qwen2.5-0.5b-instruct-q8_0.gguf. rustc 1.99.1, node v24.21.0, WebView2 158.0.4370.45, Windows 11 Pro 10.0.26300.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed, 0 failed. The added message became its own user turn after the first part of the reply, and the native model answered BANANA. The click landed before the first visible token, so this run exercised the new wait for the runtime session.

passed 3, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ae05175980e2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tap.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_152447Z_desktop-mpi-window_ae05175`
