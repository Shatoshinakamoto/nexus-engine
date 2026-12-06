# 2026-12-06_090031Z_drive-safeguards_1faf6b4 — DRV-15: growth and staging integration tests (no-fail-fast)

- **Date (UTC) / duration:** 2026-12-06T09:00:31Z / 98.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1faf6b4750af4fbd604e5c4f3e86dbb084f45313 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** cloud container

## What was tested and why

grow_native (incl. new growth_writes_go_through_the_drive_write_guard), runtime_integration, desktop_routes, desktop_tasks_server

## How it was run

cargo test -p nexus-runtime --no-fail-fast --test grow_native --test runtime_integration --test desktop_routes --test desktop_tasks_server

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 75, failed 1, skipped 3 (tests); exit code 101; duration 98.4 s.

## Failures and analysis

desktop_tasks_cover_slices_gpu_updates_and_media fails pre-existing (hard-link refusal, also fails on clean main 1faf6b47)

## Verdict: partial

The command ended with exit code 101.

## How to reproduce

Check out commit `1faf6b4750af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_090031Z_drive-safeguards_1faf6b4`
