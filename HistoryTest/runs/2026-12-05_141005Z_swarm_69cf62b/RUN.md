# 2026-12-05_141005Z_swarm_69cf62b — SWM-13 cloud half: every nexus-swarm test, clippy, runtime swarm routes on main

- **Date (UTC) / duration:** 2026-12-05T14:10:05Z / 476.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

SWM-13 dual verification, cloud side: the whole swarm suite on current main

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 103, failed 0, skipped 0 (tests); exit code 0; duration 476.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm; cargo clippy -p nexus-swarm --all-targets -- -D warnings; cargo test -p nexus-runtime --test swarm_routes; cargo test -p nexus-runtime --lib swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_141005Z_swarm_69cf62b`
