# 2026-12-08_222858Z_claude-ui_f3f1bdb — claude-ui tests incl. Learned sites helpers and bridge rules

- **Date (UTC) / duration:** 2026-12-08T22:28:58Z / 14.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f3f1bdb997726952ebcae696c6e06eca98a5a67c / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-ui node:test suite incl. new tests/sitelearn.test.ts (learn bodies, hostile links, op allow-list, settings keys dropped, sensitive action)

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 433, failed 0, skipped 3 (tests); exit code 0; duration 14.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f3f1bdb99772` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_222858Z_claude-ui_f3f1bdb`
