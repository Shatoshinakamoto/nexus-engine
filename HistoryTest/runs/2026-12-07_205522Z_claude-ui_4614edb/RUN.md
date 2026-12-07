# 2026-12-07_205522Z_claude-ui_4614edb — claude-ui suite after CWF-9 export button

- **Date (UTC) / duration:** 2026-12-07T20:55:22Z / 15.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4614edbf / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

tsc + full claude-ui test suite (views-bridge every-method test includes coord.exportMemory)

## How it was run

cd claude-ui; npx tsc --noEmit -p .; npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See log

passed 357, failed 0, skipped 0 (tests); exit code 0; duration 15.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4614edbf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205522Z_claude-ui_4614edb`
