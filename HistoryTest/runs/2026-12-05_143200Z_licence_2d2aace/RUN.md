# 2026-12-05_143200Z_licence_2d2aace — D31 licence pools: nexus-ollama lib tests

- **Date (UTC) / duration:** 2026-12-05T14:32:00Z / 1.1 s
- **Requested by / task or thread:** thread: Add license-aware routing and detection
- **Commit / branch / PR:** 2d2aace5ae62bfb698c6b0b20934160235593ccb / not recorded
- **Area / components under test:** licence (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of nexus-ollama incl. licence_pool (routed/partial/denied/unknown/use_denied, invalid policies, strict JSON) and the earlier runtime licence manifest tests.

## How it was run

cargo test -p nexus-ollama --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 86, failed 0, skipped 0 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2d2aace5ae62` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143200Z_licence_2d2aace`
