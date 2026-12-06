# 2026-12-06_202348Z_claude-ui_e60be9e — claude-ui tests with local connectors (DEV-36)

- **Date (UTC) / duration:** 2026-12-06T20:23:48Z / 12.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e60be9e286a0dfd05db6d63be7ea66dcc3d4bdb8 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui tests, including tests/local-connectors.test.ts (command-line splitter, pinned presets, Windows npx.cmd, refusals mirroring the shell, preview bridge flow) and the bridge allow-list test with the four localMcp.* methods.

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 308, failed 0, skipped 0 (tests); exit code 0; duration 12.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e60be9e286a0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202348Z_claude-ui_e60be9e`
