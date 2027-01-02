# 2027-01-02_131523Z_ci_0a28ece — The failed core test and core clippy

- **Date (UTC) / duration:** 2027-01-02T13:15:23Z / 28.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0a28ece9b7ad3f82ecb77c30dfd50df84fe366e5 / not recorded
- **Area / components under test:** ci (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 28.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0a28ece9b7ad` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun4.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_131523Z_ci_0a28ece`
