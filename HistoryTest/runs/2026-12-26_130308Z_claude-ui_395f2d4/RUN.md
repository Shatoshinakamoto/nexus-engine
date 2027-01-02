# 2026-12-26_130308Z_claude-ui_395f2d4 — claude-ui unit tests with pickers, schema forms, places and the text-box gate

- **Date (UTC) / duration:** 2026-12-26T13:03:08Z / 24.9 s
- **Requested by / task or thread:** easy-use-interface
- **Commit / branch / PR:** 395f2d46 / claude/project-thread-nt08zq
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UIX-07..10 and UIX-12: rules behind pickers, forms from tool schemas (hostile ones included), the list of tabs, and the gate against bare text boxes

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 753, failed 0, skipped 2 (tests); exit code 0; duration 24.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `395f2d46` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130308Z_claude-ui_395f2d4`
