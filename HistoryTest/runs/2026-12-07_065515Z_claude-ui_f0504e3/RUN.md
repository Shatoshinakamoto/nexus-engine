# 2026-12-07_065515Z_claude-ui_f0504e3 — UI tests with Develop task cards with diffs (DEV-19)

- **Date (UTC) / duration:** 2026-12-07T06:55:15Z / 12.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f0504e3f84aad388ed15649f443bb71d9987a3e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui node tests incl. file-changes.test.ts (block parsing, unsafe paths, caps, linked checks, display)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 330, failed 0, skipped 0 (tests); exit code 0; duration 12.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f0504e3f84aa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065515Z_claude-ui_f0504e3`
