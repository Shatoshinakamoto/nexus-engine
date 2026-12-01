# 2026-12-01_101327Z_dp_04453c8 — NT-06 DP-SGD, accountant, passive privacy budget, dp_required verify

- **Date (UTC) / duration:** 2026-12-01T10:13:27Z / 152.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 04453c88 / claude/project-thread-ys5ujq
- **Area / components under test:** dp (unit test)
- **Machine:** cloud container

## What was tested and why

dp, passive_train, nxu and train_native unit tests: accountant reference match, composition, noise statistics, DP-SGD learns, signed epsilon claim, budget refusal, dp_required refusal

## How it was run

cargo test --release -p nexus-runtime --lib filtered to the four modules

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 33, failed 1, skipped 0 (tests); exit code 101; duration 152.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `04453c88` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101327Z_dp_04453c8`
