# 2026-11-28_203904Z_claude-rust_3618642 — installer tests after SetDirectory condition fix

- **Date (UTC) / duration:** 2026-11-28T20:39:04Z / 0.4 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** 361864270ad976d380e21ebd91b0fda79606981a (plus uncommitted changes) / w6-wxs3
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust script tests (36): SetDirectory condition as element text, both NSIS registry values, conflict-marker scan

## How it was run

npm --prefix claude-rust test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_203904Z_claude-rust_3618642`
