# 2026-12-01_112040Z_desktop-mpi-window_4488bba — MPI-12 Add to answer in the real NEXUS Desktop window on Windows (--mpi-only)

- **Date (UTC) / duration:** 2026-12-01T11:20:40Z / not recorded
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** 4488bba6753511f35709cf651cd23eb4b3483ede / not recorded
- **Area / components under test:** desktop-mpi-window (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

MPI-12: in the real Tauri/WebView2 window on the owner's PC, start a long reply on the native runtime, click Add to answer, check the added message becomes its own turn and the model follows it.

## How it was run

Detached worktree on A:, release proxy+runtime, claude-ui build, claude-rust debug app; node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --mpi-only --model qwen2.5-0.5b-instruct-q8_0.gguf. rustc 1.99.1, node v24.21.0, WebView2 158.0.4370.45, Windows 11 Pro 10.0.26300.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2 passed, 1 failed. The app started its real proxy and native runtime; the badge said Adds live; all 17 views opened without page errors. The Add to answer check failed.

passed 2, failed 1, skipped 0.

## Failures and analysis

The added message was not its own user turn after the first part of the reply. Likely cause (analysis, not proven): the 0.5B model on the PC finished the 400-token reply before the separate type and click driver calls landed, so there was nothing to add to. The harness now allows 4000 tokens, types and clicks in one page call, and reports the state at the click; re-run follows.

## Verdict: fail

No reason recorded.

## How to reproduce

On Windows: build as above, then node claude-rust\tests\e2e\tauri-native-clickthrough.mjs --mpi-only --model <gguf> --app <claude-rust.exe> --services <release dir> --work A:\nexus-tests\ct-mpi --out A:\nexus-tests\ct-mpi-out

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tap.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_112040Z_desktop-mpi-window_4488bba`
