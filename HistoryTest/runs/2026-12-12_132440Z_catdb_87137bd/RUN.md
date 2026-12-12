# 2026-12-12_132440Z_catdb_87137bd — Fixes from PC checks LRN-PC-2 and LRN-PC-4 (re-run after path digit rule)

- **Date (UTC) / duration:** 2026-12-12T13:24:40Z / 276.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 87137bd83d7f5bab23da345d8abbbf7f7c7ad8cd / not recorded
- **Area / components under test:** catdb (integration test)
- **Machine:** cloud container

## What was tested and why

catdb tests incl. panics_of_different_tests_are_different_shapes, proxy lesson tests incl. fix_recorded_after_the_failure_shows_on_the_blocked_retry, runtime lessons swarm lab

## How it was run

bash /tmp/lrnre.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 0 (tests); exit code 0; duration 276.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132440Z_catdb_87137bd`
