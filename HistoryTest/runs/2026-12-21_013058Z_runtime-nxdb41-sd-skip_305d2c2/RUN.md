# 2026-12-21_013058Z_runtime-nxdb41-sd-skip_305d2c2 — nxdb41 test after the report-every-case change: build + skip without a model

- **Date (UTC) / duration:** 2026-12-21T01:30:58Z / 1.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 305d2c27b83109bbbf4b3e28e238358843a18dfe (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nxdb41-sd-skip (integration test)
- **Machine:** cloud container

## What was tested and why

Compiles the reworked PC-NXDB-41-1 test (every case reported, machine-noise control) and checks both tests skip cleanly without NEXUS_REAL_SD2_DIR

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 1.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_013058Z_runtime-nxdb41-sd-skip_305d2c2`
