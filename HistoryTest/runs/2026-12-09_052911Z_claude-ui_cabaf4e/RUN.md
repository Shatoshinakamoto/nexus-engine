# 2026-12-09_052911Z_claude-ui_cabaf4e — claude-ui tests incl. Embodied memory card helpers and bridge rules (EMB-13b)

- **Date (UTC) / duration:** 2026-12-09T05:29:11Z / 14.6 s
- **Requested by / task or thread:** thread Design embodied-AI database architectures
- **Commit / branch / PR:** cabaf4eedaf592554c726ed3a6353f8e75c74bb9 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Full claude-ui suite after adding the Embodied memory card: tests/embodb.test.ts checks the switch body (two booleans, writes imply on), non-boolean refusal, extra keys dropped, the switch is sensitive, no window action runs a tool, and status summaries survive hostile shapes.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 436, failed 0, skipped 3 (tests); exit code 0; duration 14.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cabaf4eedaf5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_052911Z_claude-ui_cabaf4e`
