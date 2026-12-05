# 2026-12-05_185155Z_swarm_b3c2f9e — SWM-13 part 1 after merging main (2026-12-05 evening): nexus-swarm tests, clippy, runtime swarm routes

- **Date (UTC) / duration:** 2026-12-05T18:51:55Z / 221.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b3c2f9ef49a9b75943ca6e2c8ab47b1b03cdec99 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check before merging PR #464 after merging origin/main

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 97, failed 0, skipped 0 (tests); exit code 0; duration 221.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm; cargo clippy -p nexus-swarm --all-targets -- -D warnings; cargo test -p nexus-runtime --test swarm_routes

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_185155Z_swarm_b3c2f9e`
