# 2026-12-21_012443Z_runtime-nxdb41-repeat24_305d2c2 — PC-NXDB-41-1 control: same SD 2.1 request 4 times with 24 rayon threads on 4 cores

- **Date (UTC) / duration:** 2026-12-21T01:24:43Z / 361.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 305d2c27b83109bbbf4b3e28e238358843a18dfe (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb41-repeat24 (integration test)
- **Machine:** cloud container

## What was tested and why

Checks whether the PC's thread count (24) alone makes the CPU SD 2.1 generator non-repeatable

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 361.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_012443Z_runtime-nxdb41-repeat24_305d2c2`
