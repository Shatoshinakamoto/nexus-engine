# 2026-12-08_225140Z_sitelearn_8b539a4 — SL-7b/SL-2/SL-9 Rust tests: nexus-catdb, nexus-sitelearn, nexus-swarm

- **Date (UTC) / duration:** 2026-12-08T22:51:40Z / 72.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8b539a4a2d96d1a3c1918459c7dca289010ed9c2 / not recorded
- **Area / components under test:** sitelearn (integration test)
- **Machine:** cloud container

## What was tested and why

catdb contracts + .dbrt exporter tests, sitelearn unit/integration incl. MCP handler, swarm topic/capability tests

## How it was run

cargo test -p nexus-catdb -p nexus-sitelearn -p nexus-swarm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 180, failed 0, skipped 0 (tests); exit code 0; duration 72.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-catdb -p nexus-sitelearn -p nexus-swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_225140Z_sitelearn_8b539a4`
