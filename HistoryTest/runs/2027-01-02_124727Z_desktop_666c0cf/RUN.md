# 2027-01-02_124727Z_desktop_666c0cf — NEXUS Desktop: the share-records switch, lessons with 100 answers, orders of 2 hours

- **Date (UTC) / duration:** 2027-01-02T12:47:27Z / 58.7 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 666c0cf3df144c5a9b8ae5dd8e1150b70a19cfa0 / not recorded
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Window tests, type check, strings, parity of the Rust core with the TypeScript tables, dialog wording, packaging scripts.

## How it was run

the desktop steps of ci.yml

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 955, failed 2, skipped 3 (tests); exit code 1; duration 58.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `666c0cf3df14` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_124727Z_desktop_666c0cf`
