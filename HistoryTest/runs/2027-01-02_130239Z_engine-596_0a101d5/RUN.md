# 2027-01-02_130239Z_engine-596_0a101d5 — 596 containment branch on the joint base

- **Date (UTC) / duration:** 2027-01-02T13:02:39Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0a101d59de31f752f31ebdaf50c2ed0303f9f894 / not recorded
- **Area / components under test:** engine-596 (integration test)
- **Machine:** cloud container

## What was tested and why

Merged tree of the containment branch on joint base f120f2e74

## How it was run

cargo, npm, python suites in the cloud container

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

release E2E and the full workspace run were not done here

## How to reproduce

Check out commit `0a101d59de31` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_130239Z_engine-596_0a101d5`
