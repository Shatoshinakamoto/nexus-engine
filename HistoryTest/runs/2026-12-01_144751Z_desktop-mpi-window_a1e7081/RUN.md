# 2026-12-01_144751Z_desktop-mpi-window_a1e7081 — MPI-12 Add to answer in the real NEXUS Desktop window on Windows, re-run with the hardened check

- **Date (UTC) / duration:** 2026-12-01T14:47:51Z / not recorded
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** a1e7081e1aa7561ad0c9d9c0a69a09738a8c4317 / not recorded
- **Area / components under test:** desktop-mpi-window (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-run of the MPI-12 real-window check after #425 (longer reply, type and click in one page call, diagnostics).

## How it was run

Same as the run before: detached worktree on A:, release proxy+runtime, claude-ui build, claude-rust debug; node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --mpi-only --model qwen2.5-0.5b-instruct-q8_0.gguf. rustc 1.99.1, node v24.21.0, WebView2 158.0.4370.45, Windows 11 Pro 10.0.26300.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2 passed, 1 failed. The reply was still writing when Add to answer was clicked; the stream then ended with 'upstream stream failed'.

passed 2, failed 1, skipped 0.

## Failures and analysis

Root cause found in the cloud: the proxy's upstream client has a whole-request timeout (NEXUS_UPSTREAM_TIMEOUT_SECS, default 30 s). The desktop app does not set it, so every injectable reply longer than 30 s is cut with 'upstream stream failed' (the check failed at about 33 s). The Linux harness sets 900 s, which hid it. Reproduced by the unit test inject_stream_outlives_the_whole_request_upstream_timeout (fails before the fix with exactly this error). Fixed in the proxy: injectable streams use a 4 h cap with a 300 s idle limit. The first run (11:20Z) most likely failed the same way.

## Verdict: fail

No reason recorded.

## How to reproduce

On Windows: node claude-rust\tests\e2e\tauri-native-clickthrough.mjs --mpi-only --model <gguf> --app <claude-rust.exe> --services <release dir> --work A:\nexus-tests\ct-mpi --out A:\nexus-tests\ct-mpi-out2

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tap.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_144751Z_desktop-mpi-window_a1e7081`
