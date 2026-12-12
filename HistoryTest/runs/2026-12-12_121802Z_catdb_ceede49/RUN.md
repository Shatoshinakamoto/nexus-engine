# 2026-12-12_121802Z_catdb_ceede49 — LRN re-check on main before resolve (after runtime build fix ceede49): catdb, proxy lessons, lessons swarm lab

- **Date (UTC) / duration:** 2026-12-12T12:18:02Z / 255.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ceede496601104f62af29a963dcd5b77c2e78463 / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

All experience-memory tests on current main; previous run 2026-12-12_121411Z failed only because main's nexus-runtime did not compile (device_inventory.rs, fixed upstream in ceede496)

## How it was run

bash /tmp/lrnre.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 52, failed 0, skipped 0 (tests); exit code 0; duration 255.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-catdb; cargo test -p nexus-proxy --lib failure_lessons_tests; cargo test -p nexus-runtime --test lessons_share_lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121802Z_catdb_ceede49`
