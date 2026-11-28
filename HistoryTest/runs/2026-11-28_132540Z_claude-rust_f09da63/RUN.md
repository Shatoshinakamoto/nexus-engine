# 2026-11-28_132540Z_claude-rust_f09da63 — Tauri window on Xvfb: smoke plus safeguard-friction suite (source build)

- **Date (UTC) / duration:** 2026-11-28T13:25:40Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** f09da63f196dab6b1ec96bf9b240d0d88e78e801 / claude/project-thread-4k41l7
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real NEXUS Desktop window under WebKitWebDriver on Xvfb with real key presses in the native dialogs: the 30 existing checks plus 6 friction checks (burst of 7 approvals, connection save, file save, sensitive settings change, 120 s expiry, loopback names).

## How it was run

cargo build; build gateway bundle; xvfb-run dbus-run-session node tests/e2e/tauri-smoke.mjs --friction with an unlocked throwaway keyring, as a non-root user.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

36/36 pass. The expiry check failed before the fix (the dialog stayed on screen 30 s after the 2-minute expiry).

passed 36, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

see claude-rust/tests/e2e/tauri-smoke.mjs header; add --friction

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/final.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132540Z_claude-rust_f09da63`
