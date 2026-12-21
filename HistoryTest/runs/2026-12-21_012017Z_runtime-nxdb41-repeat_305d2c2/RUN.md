# 2026-12-21_012017Z_runtime-nxdb41-repeat_305d2c2 — PC-NXDB-41-1 control: same SD 2.1 request drawn 4 times from one load (no NXDB)

- **Date (UTC) / duration:** 2026-12-21T01:20:17Z / 246.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 305d2c27b83109bbbf4b3e28e238358843a18dfe (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb41-repeat (integration test)
- **Machine:** cloud container

## What was tested and why

Checks whether the runtime's CPU SD 2.1 generator is bit-repeatable in the cloud, after the PC showed differing pixels between repeated draws

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 246.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `305d2c27b831` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_012017Z_runtime-nxdb41-repeat_305d2c2`
