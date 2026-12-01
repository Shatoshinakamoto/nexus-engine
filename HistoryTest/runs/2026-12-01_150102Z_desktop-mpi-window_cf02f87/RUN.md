# 2026-12-01_150102Z_desktop-mpi-window_cf02f87 — MPI-12 Add to answer in the real NEXUS Desktop window on Windows, run 3 (after the proxy stream-timeout fix)

- **Date (UTC) / duration:** 2026-12-01T15:01:02Z / not recorded
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** cf02f87dd348ac1c3bd81188b999b1c0b6f73af7 / not recorded
- **Area / components under test:** desktop-mpi-window (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Third real-window MPI-12 run, after #429 (injectable proxy streams no longer cut at 30 s).

## How it was run

As runs 1 and 2: detached worktree on A:, release proxy+runtime, claude-ui build, claude-rust debug; tauri-native-clickthrough.mjs --mpi-only with Qwen 2.5 0.5B Q8_0. rustc 1.99.1, node v24.21.0, WebView2 158.0.4370.45, Windows 11 Pro 10.0.26300.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2 passed, 1 failed. The stream-timeout fix held: the reply streamed for 8 min 53 s without error. The added message was not applied.

passed 2, failed 1, skipped 0.

## Failures and analysis

The click landed before the first token, while the runtime had not yet sent its session line to the proxy (the button shows on the proxy's own first line). The proxy answered 409 not_ready, the UI showed a refusal toast that had closed by the end of the reply, and the message stayed in the composer. Reproduced by the unit test inject_before_the_runtime_session_line_waits_and_is_relayed (409 before the fix). Fixed in the proxy: a native injection now waits up to 60 s for the runtime's side. The harness now also reads toasts right after the click.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `cf02f87dd348` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tap.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150102Z_desktop-mpi-window_cf02f87`
