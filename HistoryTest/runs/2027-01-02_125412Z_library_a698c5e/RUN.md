# 2027-01-02_125412Z_library_a698c5e — Open library on the joint engine branch with the joint branch's pending setup_host fix applied: UI, core, coverage audit

- **Date (UTC) / duration:** 2027-01-02T12:54:12Z / 148.4 s
- **Requested by / task or thread:** Claude (cloud)
- **Commit / branch / PR:** a698c5e00a94cb75e1a811cd1c4eebfe0954eeb5 (plus uncommitted changes) / PR 591
- **Area / components under test:** library (integration test)
- **Machine:** cloud container

## What was tested and why

Desktop and static checks of the open library

## How it was run

bash part2.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 959, failed 0, skipped 0 (tests); exit code 1; duration 148.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Run the commands in command.txt from the commit named with that patch applied

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125412Z_library_a698c5e`
