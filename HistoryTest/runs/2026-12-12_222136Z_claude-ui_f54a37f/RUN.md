# 2026-12-12_222136Z_claude-ui_f54a37f — claude-ui full test suite after NTI-31..37/66

- **Date (UTC) / duration:** 2026-12-12T22:21:36Z / 16.7 s
- **Requested by / task or thread:** NTI-31..37/66 model management
- **Commit / branch / PR:** f54a37fe60476ca5b3c395e19a968e8f7193c4f0 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All UI tests incl. model-hub (7) and chat-plus (13) and the bridge allow-list test.

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 501, failed 0, skipped 3 (tests); exit code 0; duration 16.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222136Z_claude-ui_f54a37f`
