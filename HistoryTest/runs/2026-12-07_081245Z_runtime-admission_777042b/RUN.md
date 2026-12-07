# 2026-12-07_081245Z_runtime-admission_777042b — R9 shortest-first admission (preempted first) + runtime_integration

- **Date (UTC) / duration:** 2026-12-07T08:12:45Z / 96.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 777042bad7bab10922dd0a828af40c49d5e4f58d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-admission (integration test)
- **Machine:** cloud container

## What was tested and why

Shortest-prompt-first admission with bounded bypass and preempted-first re-admission (default), plus every serving/batching/prefix test

## How it was run

cargo test -p nexus-runtime --lib batch decode_loop, then --test runtime_integration (debug, CARGO_PROFILE_DEV_DEBUG=0)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 82, failed 0, skipped 3 (tests); exit code 0; duration 96.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `777042bad7ba` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_081245Z_runtime-admission_777042b`
