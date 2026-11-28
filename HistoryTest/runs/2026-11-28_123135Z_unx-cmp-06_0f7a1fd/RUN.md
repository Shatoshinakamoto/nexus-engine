# 2026-11-28_123135Z_unx-cmp-06_0f7a1fd — unx-cmp-06

- **Date (UTC) / duration:** 2026-11-28T12:31:35Z / 166.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0f7a1fd0bab2b5510e71be8e544a2c9630b990b4 (plus uncommitted changes) / not recorded
- **Area / components under test:** unx-cmp-06 (unit test)
- **Machine:** cloud container

## What was tested and why

Licence aggregation (UNX-CMP-06) tests: nexus_detect license_aggregate and composite_v21 ledger aggregate

## How it was run

cargo test -p nexus-detect license; cargo test -p nexus-runtime every_ledger_entry_carries_the_licence_aggregate

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 166.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0f7a1fd0bab2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_123135Z_unx-cmp-06_0f7a1fd`
