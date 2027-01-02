# 2027-01-02_124802Z_library_2fa1a0e — Open library on the joint engine branch: desktop UI, claude-rust core, coverage audit, docs tests, E2E validate and F-20

- **Date (UTC) / duration:** 2027-01-02T12:48:02Z / 41.9 s
- **Requested by / task or thread:** Claude (cloud)
- **Commit / branch / PR:** 2fa1a0e473642b1d5c785b85cb8924ca7a51d5d0 / PR 591
- **Area / components under test:** library (integration test)
- **Machine:** cloud container

## What was tested and why

Desktop, docs and static checks of the open library on the joint engine branch

## How it was run

bash part2.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 957, failed 2, skipped 0 (tests); exit code 1; duration 41.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Run the commands in command.txt from the commit named

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_124802Z_library_2fa1a0e`
