# 2026-12-12_131945Z_catdb_81daaa2 — Fixes from PC checks LRN-PC-2 (shapes keep test/file names, hints off) and LRN-PC-4 (fresh fix on blocked retry)

- **Date (UTC) / duration:** 2026-12-12T13:19:45Z / 271.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 81daaa27bb9f8ca52b74220c3445a0f2d4c84225 / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

catdb tests incl. panics_of_different_tests_are_different_shapes, proxy lesson tests incl. fix_recorded_after_the_failure_shows_on_the_blocked_retry, runtime lessons swarm lab

## How it was run

bash /tmp/lrnre.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 1, skipped 0 (tests); exit code 1; duration 271.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131945Z_catdb_81daaa2`
