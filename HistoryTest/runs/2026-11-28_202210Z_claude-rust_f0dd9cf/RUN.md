# 2026-11-28_202210Z_claude-rust_f0dd9cf — installer static tests after MSI follow-up

- **Date (UTC) / duration:** 2026-11-28T20:22:10Z / 0.3 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** f0dd9cfd3e6a3452af235e20aa7f5f62322c4153 (plus uncommitted changes) / w6-msi2
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

script tests including INSTALLDIR command-line and WebView2 embed checks

## How it was run

npm --prefix claude-rust test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_202210Z_claude-rust_f0dd9cf`
