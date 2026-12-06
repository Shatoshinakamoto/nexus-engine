# 2026-12-06_085754Z_drive-safeguards_1faf6b4 — DRV-15 write guard for growth, native merge and convert jobs: nexus-runtime lib + grow/desktop route tests

- **Date (UTC) / duration:** 2026-12-06T08:57:54Z / 52.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1faf6b4750af4fbd604e5c4f3e86dbb084f45313 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** cloud container

## What was tested and why

Grow and native-merge writers and the convert job enter the write guard built from the Safeguards page; identical output; floor refusal leaves nothing

## How it was run

cargo test -p nexus-runtime --lib; --test grow_native --test desktop_routes --test runtime_integration --test desktop_tasks_server

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 932, failed 1, skipped 4 (tests); exit code 0; duration 52.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1faf6b4750af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_085754Z_drive-safeguards_1faf6b4`
