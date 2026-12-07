# 2026-12-07_072332Z_drive-safeguards_ed7bb10 — DRV-8 drive temperature and health readings: unit, guard, registry and route tests

- **Date (UTC) / duration:** 2026-12-07T07:23:32Z / 147.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ed7bb102988090d655c8d0ae15dc186fa3dd793a (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

New drive_health.rs (NVMe health log and Windows temperature descriptor parsers, Linux hwmon reader on a fake sysfs, heat-pause watcher), storage guard wiring (drive_health config, drive-hot pause and report), registry entry storage_drive_health (off, 22 entries), slice-run --drive-health/--drive-hot-c, nexus-ollama drive-health command; regression of nexus-ollama lib and nexus-runtime lib (includes safeguards and server route tests).

## How it was run

cargo test -p nexus-ollama --lib; cargo test -p nexus-runtime --lib; nexus-ollama drive-health . (cloud container: no sensor, reported plainly); Windows: clippy --target x86_64-pc-windows-gnu on the guard modules (scratch crate)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1099, failed 0, skipped 4 (tests); exit code 0; duration 147.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ed7bb1029880` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_072332Z_drive-safeguards_ed7bb10`
