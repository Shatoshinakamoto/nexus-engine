# 2026-12-13_002833Z_browser-agent-desktop_58891b4 — NTI-78 desktop bridge: browse.start/status/stop with a scripted nexus-browse

- **Date (UTC) / duration:** 2026-12-13T00:28:33Z / 28.4 s
- **Requested by / task or thread:** NTI-78
- **Commit / branch / PR:** 58891b4e1fee3fdfe618b08a7fd30fcab280bcbd (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Bridge methods browse.start, browse.status and browse.stop in claude-rust core (browse_bridge.rs): field checks, the native Start dialog first, each question relayed to its own native dialog with the answer bound to the question number, fixed --flag=value arguments, cleared environment, Offline Mode (on = one-time exception, unreadable = refused), bad output and unknown kinds fail closed, one run at a time (E_BUSY), Stop declines the open question through the inbox and the refusal is logged.

## How it was run

cargo test -p claude-rust-core --lib browse (6 tests: 4 in browse_bridge.rs, 2 bridge tests that run /bin/sh stand-ins for nexus-browse speaking the pipe protocol; the real-Chromium test is ignored here and recorded in its own run).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 1 (tests); exit code 0; duration 28.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib browse

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_002833Z_browser-agent-desktop_58891b4`
