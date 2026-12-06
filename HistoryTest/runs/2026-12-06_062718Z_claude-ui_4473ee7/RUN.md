# 2026-12-06_062718Z_claude-ui_4473ee7 — claude-ui tests with provider and connector catalogs

- **Date (UTC) / duration:** 2026-12-06T06:27:18Z / 10.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 4473ee7703803a6db9cc4dfa62e0f9c899873d73 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

UI unit tests incl. provider-catalog (https only, 9router ids) and connector-tools (presets, tools prompt, nexus-tool parser allow-list, fenced results), bridge method allow-list with mcp.*

## How it was run

npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 293, failed 0, skipped 0 (tests); exit code 0; duration 10.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4473ee770380` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_062718Z_claude-ui_4473ee7`
