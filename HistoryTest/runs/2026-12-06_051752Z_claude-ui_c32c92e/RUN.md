# 2026-12-06_051752Z_claude-ui_c32c92e — claude-ui unit tests after Develop Claude parity (DEV-21..24)

- **Date (UTC) / duration:** 2026-12-06T05:17:52Z / 10.6 s
- **Requested by / task or thread:** Develop tab Claude parity thread
- **Commit / branch / PR:** c32c92eea2b2d9c9efe0e68a22e8e6ccba6bed37 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All UI unit tests, including the new suite for styles, thinking split, slash commands, side panels, file fencing, Bypass parsing and the mock shell's Bypass rules.

## How it was run

npm test in claude-ui (tsx + node:test), after tsc --noEmit and check:i18n passed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 275, failed 0, skipped 0 (tests); exit code 0; duration 10.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c32c92eea2b2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_051752Z_claude-ui_c32c92e`
