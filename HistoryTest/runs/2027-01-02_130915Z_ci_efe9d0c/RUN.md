# 2027-01-02_130915Z_ci_efe9d0c — Failed replay steps again after the joint-branch repair

- **Date (UTC) / duration:** 2027-01-02T13:09:15Z / 295.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** efe9d0cc885c3291bda72d8b7e6a243ccb4bbe81 / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1043, failed 0, skipped 3 (tests); exit code 101; duration 295.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `efe9d0cc885c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun3.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_130915Z_ci_efe9d0c`
