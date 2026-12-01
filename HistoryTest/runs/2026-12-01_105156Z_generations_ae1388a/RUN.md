# 2026-12-01_105156Z_generations_ae1388a — NT-05 generations and adapter tests after merging main (RCR-5 part 3 adapter changes)

- **Date (UTC) / duration:** 2026-12-01T10:51:56Z / 158.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ae1388a5 / claude/project-thread-ys5ujq
- **Area / components under test:** generations (integration test)
- **Machine:** cloud container

## What was tested and why

adapter_generations unit tests and adapter_generations_http, cube_adapters, desktop_routes integration tests on the merged tree

## How it was run

cargo test --release -p nexus-runtime --lib adapter_generations; --test adapter_generations_http --test cube_adapters --test desktop_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 158.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ae1388a5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105156Z_generations_ae1388a`
