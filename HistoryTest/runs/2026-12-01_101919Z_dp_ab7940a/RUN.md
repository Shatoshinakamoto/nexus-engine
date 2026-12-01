# 2026-12-01_101919Z_dp_ab7940a — NT-06 DP tests, rerun after the test fix

- **Date (UTC) / duration:** 2026-12-01T10:19:19Z / 0.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ab7940a5 / claude/project-thread-ys5ujq
- **Area / components under test:** dp (unit test)
- **Machine:** cloud container

## What was tested and why

dp, passive_train, nxu and train_native unit tests

## How it was run

cargo test --release -p nexus-runtime --lib filtered to the four modules

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ab7940a5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101919Z_dp_ab7940a`
