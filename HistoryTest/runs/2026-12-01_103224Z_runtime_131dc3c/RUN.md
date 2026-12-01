# 2026-12-01_103224Z_runtime_131dc3c — After merging main: runtime desktop task tests, nexus-ollama big_model, clippy-free build of the merge

- **Date (UTC) / duration:** 2026-12-01T10:32:24Z / 45.5 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** 131dc3c4dbcf0088094e72af2790b2cccee0a9b2 / #417
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check the desktop task registry and routes and the slice run/fuse controls after main (swarm manager, other runtime changes) was merged in.

## How it was run

cargo test --release -p nexus-runtime --lib desktop_tasks; --test desktop_tasks_server; --test swarm_routes; cargo test --release -p nexus-ollama big_model

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 45.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `131dc3c4dbcf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103224Z_runtime_131dc3c`
