# 2026-11-28_210322Z_claude-rust_1a3a285 — installer tests after command-line INSTALLDIR restore

- **Date (UTC) / duration:** 2026-11-28T21:03:22Z / 0.4 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** 1a3a28542d7421b1db9b6e55a05cddc0886b9acd (plus uncommitted changes) / w6-wxs4
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust script tests (36) with checks for the INSTALLDIR save/restore SetProperty actions and the conflict-marker scan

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_210322Z_claude-rust_1a3a285`
