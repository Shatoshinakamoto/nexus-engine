# 2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140 — CWF-8: coord unit tests (inbox rendered, unread view) + MCP e2e + UI suite

- **Date (UTC) / duration:** 2026-12-07T06:59:24Z / 23.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f5e514051a072259eb844e9880c1e7f1a1d35934 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust-coord-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

inbox returns trust-labelled rendered text; view counts unread per thread; claude-ui coordWake + DevelopThreads wake switch

## How it was run

cargo test --lib coord::, scripts/coord_e2e.py, claude-ui tsc + tsx node:test suite

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 330, failed 0, skipped 0 (tests); exit code 0; duration 23.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f5e514051a07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140`
