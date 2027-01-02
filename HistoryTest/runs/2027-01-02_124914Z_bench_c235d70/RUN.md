# 2027-01-02_124914Z_bench_c235d70 — Benchmark batch on the joint engine base f120f2e74

- **Date (UTC) / duration:** 2027-01-02T12:49:14Z / 681.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c235d701f2e5df5f9568eedea9eaddf210a9771d / 617
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

The benchmark scoring changes of PR 617 after merging the joint engine base (main 73e5b939a)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 356, failed 0, skipped 6 (tests); exit code 0; duration 681.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c235d701f2e5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nbs617check.sh`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_124914Z_bench_c235d70`
