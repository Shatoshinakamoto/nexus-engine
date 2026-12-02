# 2026-12-02_063211Z_drive-safeguards_5f4d4bd — nexus-runtime safeguards and desktop task route tests

- **Date (UTC) / duration:** 2026-12-02T06:32:11Z / 103.4 s
- **Requested by / task or thread:** Archive benchmarks and protect drives
- **Commit / branch / PR:** 5f4d4bdb1873717caac1c3aa5d109060b6a36baf (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

fourth_mode_safeguards (17 entries, storage_* defaults and toggles) and desktop_task_routes

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 103.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5f4d4bdb1873` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_063211Z_drive-safeguards_5f4d4bd`
