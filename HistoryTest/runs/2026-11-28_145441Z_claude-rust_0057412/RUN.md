# 2026-11-28_145441Z_claude-rust_0057412 — Tauri window friction suite with Offline Mode off, source build and after a dpkg upgrade

- **Date (UTC) / duration:** 2026-11-28T14:54:41Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** 0057412a7ccf7f19d4bae6b2b6a8559e3a032d64 / claude/project-thread-4k41l7
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Friction suite with --offline-off (38 checks) on the source build, and the same 38 checks against an installed .deb that was upgraded in place from the earlier package, then removed.

## How it was run

tauri-smoke.mjs --friction --offline-off; dpkg -i old.deb; dpkg -i new.deb; installed run; dpkg -r.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

38/38 and 38/38 pass (37/37 without --offline-off).

passed 76, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `0057412a7ccf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/installed2.log`: log of the run
- `logs/moff.log`: log of the run
- `logs/package-deb2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_145441Z_claude-rust_0057412`
