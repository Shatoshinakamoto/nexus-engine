# 2026-12-12_145751Z_fourth-mode-caps_e56dc7e — XIV proxy savepoints incl. MCP grid state

- **Date (UTC) / duration:** 2026-12-12T14:57:51Z / 123.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e56dc7e05d7bd8765d2f88accdfb37842e95b60e / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Domain XIV column 8 on all 12 nexus-proxy grid endpoints now that the savepoint image includes the MCP grid pins and pipe artifacts; plus router_builds, the proxy grid route behaviour test and the proxy layer suite.

## How it was run

cargo test, one targeted test file per command, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 0 (tests); exit code 0; duration 123.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_145751Z_fourth-mode-caps_e56dc7e`
