# 2026-12-07_080906Z_runtime-admission_c7ae05c — R9 shortest-first admission default: batch/decode_loop unit tests + runtime_integration (re-run, disk freed)

- **Date (UTC) / duration:** 2026-12-07T08:09:06Z / 6.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c7ae05c75b4c5cce998bc1bece2062cb2f1c0c84 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-admission (integration test)
- **Machine:** cloud container

## What was tested and why

Shortest-prompt-first admission with bounded bypass (default) and every serving/batching/prefix test

## How it was run

cargo test -p nexus-runtime --lib batch decode_loop, then --test runtime_integration (debug, CARGO_PROFILE_DEV_DEBUG=0); 32 GB free

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 81, failed 1, skipped 3 (tests); exit code 101; duration 6.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `c7ae05c75b4c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080906Z_runtime-admission_c7ae05c`
