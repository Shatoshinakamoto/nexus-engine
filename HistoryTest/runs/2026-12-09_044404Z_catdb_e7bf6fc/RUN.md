# 2026-12-09_044404Z_catdb_e7bf6fc — Experience memory LRN-5/8/9/10 + regression of LRN-0..11

- **Date (UTC) / duration:** 2026-12-09T04:44:04Z / 131.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e7bf6fcae17e4d61122868620999e726b10dfbb8 / not recorded
- **Area / components under test:** catdb (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-catdb all tests (lessons, insights, fix ranking, feedback + lesson bundles, contracts, dbrt), nexus-proxy Failure Memory lesson tests, LRN-5/LRN-10 studies

## How it was run

bash /tmp/lrnrun.sh (cargo test -p nexus-catdb; cargo test -p nexus-proxy --lib failure_lessons_tests / failure_memory; python3 -I scripts/research/lrn_studies.py)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (tests); exit code 0; duration 131.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_044404Z_catdb_e7bf6fc`
