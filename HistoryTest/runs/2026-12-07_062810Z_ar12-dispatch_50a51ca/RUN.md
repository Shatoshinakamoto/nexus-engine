# 2026-12-07_062810Z_ar12-dispatch_50a51ca — AR-12: matvec_pool dispatch cost vs its per-call allocations

- **Date (UTC) / duration:** 2026-12-07T06:28:10Z / 0.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 50a51ca31cf27400d5e5997e91b13917b59983c2 / not recorded
- **Area / components under test:** ar12-dispatch (bench test)
- **Machine:** cloud container

## What was tested and why

run_shards with 4 and 8 trivial items, 200k calls each, spin pool (default), 4 threads; then the same per-call slot allocations alone. Decides whether an allocation-light dispatch is worth building.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `50a51ca31cf2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_062810Z_ar12-dispatch_50a51ca`
