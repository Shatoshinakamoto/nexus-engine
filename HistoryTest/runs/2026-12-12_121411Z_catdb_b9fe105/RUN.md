# 2026-12-12_121411Z_catdb_b9fe105 — LRN re-check on main before resolve: catdb, proxy lessons, lessons swarm lab

- **Date (UTC) / duration:** 2026-12-12T12:14:11Z / 214.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b9fe105efc22f8e4397846efcc5efead034ceab0 / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

All experience-memory tests on current main after 3 days of other merges

## How it was run

bash /tmp/lrnre.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 50, failed 0, skipped 0 (tests); exit code 1; duration 214.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cargo test -p nexus-catdb; cargo test -p nexus-proxy --lib failure_lessons_tests; cargo test -p nexus-runtime --test lessons_share_lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121411Z_catdb_b9fe105`
