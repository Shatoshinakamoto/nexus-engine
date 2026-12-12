# 2026-12-12_133026Z_mcp-nx-wasmi-opt3_259afd0 — MCP-NX tests with wasmi 2.0.6 back at dev opt-level 3 (Linux debug)

- **Date (UTC) / duration:** 2026-12-12T13:30:26Z / 86.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 259afd0e8dd22855567b08e5e18757f4239056dc (plus uncommitted changes) / not recorded
- **Area / components under test:** mcp-nx-wasmi-opt3 (unit test)
- **Machine:** cloud container

## What was tested and why

Restores wasmi* dev opt-level 3 after the Windows PC pass 2026-12-12_132734Z_fourth-mode-caps_a07b630 passed at opt-level 3.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 86.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `259afd0e8dd2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133026Z_mcp-nx-wasmi-opt3_259afd0`
