# 2026-12-01_145202Z_network-training_7857456 — NT-08 tests after the publish change and merging main

- **Date (UTC) / duration:** 2026-12-01T14:52:02Z / 314.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 78574561 / claude/project-thread-ys5ujq
- **Area / components under test:** network-training (integration test)
- **Machine:** cloud container

## What was tested and why

network_training, aggregate and adapter_generations unit tests; network_training_lab (two real swarm managers); adapter_generations_http; desktop_routes

## How it was run

cargo test --release -p nexus-runtime --lib -- network_training aggregate adapter_generations; --test network_training_lab --test adapter_generations_http --test desktop_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 0 (tests); exit code 0; duration 314.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `78574561` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145202Z_network-training_7857456`
