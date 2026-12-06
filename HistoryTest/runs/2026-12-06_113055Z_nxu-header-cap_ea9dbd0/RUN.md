# 2026-12-06_113055Z_nxu-header-cap_ea9dbd0 — nxu unit tests after raising the header cap to 512 KiB (NT-14)

- **Date (UTC) / duration:** 2026-12-06T11:30:55Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ea9dbd0e49c776c34c3a9be92b365626cb41519c (plus uncommitted changes) / main
- **Area / components under test:** nxu-header-cap (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime nxu and nxu_wire unit tests, incl. new an_update_with_max_targets_fits_the_header_cap

## How it was run

cargo test --release -p nexus-runtime --lib nxu (uncommitted change on top of main)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ea9dbd0e49c7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_113055Z_nxu-header-cap_ea9dbd0`
