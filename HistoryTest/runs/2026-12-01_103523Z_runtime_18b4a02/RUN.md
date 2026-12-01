# 2026-12-01_103523Z_runtime_18b4a02 — After merging main: runtime desktop task tests, swarm routes, nexus-ollama big_model

- **Date (UTC) / duration:** 2026-12-01T10:35:23Z / 167.9 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** 18b4a027bbca94c487d36a35a1e4604be9437702 / #417
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check the desktop task registry and routes and the slice run/fuse controls after main was merged in (the first try did not compile: main added nexus_inject).

## How it was run

cargo test --release -p nexus-runtime --lib desktop_tasks; --test desktop_tasks_server; --test swarm_routes; cargo test --release -p nexus-ollama big_model

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 167.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `18b4a027bbca` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103523Z_runtime_18b4a02`
