# 2026-12-02_063733Z_docs_5f4d4bd — docs tests after drive safeguards and benchmark archive pages

- **Date (UTC) / duration:** 2026-12-02T06:37:33Z / 1.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5f4d4bdb1873717caac1c3aa5d109060b6a36baf (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 1.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `5f4d4bdb1873` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_063733Z_docs_5f4d4bd`
