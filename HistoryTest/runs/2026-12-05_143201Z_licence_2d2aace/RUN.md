# 2026-12-05_143201Z_licence_2d2aace — D31 grow licence inheritance: nexus-runtime grow_nxm/native_work lib tests

- **Date (UTC) / duration:** 2026-12-05T14:32:01Z / 19.0 s
- **Requested by / task or thread:** thread: Add license-aware routing and detection
- **Commit / branch / PR:** 2d2aace5ae62bfb698c6b0b20934160235593ccb / not recorded
- **Area / components under test:** licence (unit test)
- **Machine:** cloud container

## What was tested and why

combine_licences / source_licence tests (same licence kept, NC donor not laundered, RAIL keeps commercial not permissive, unknown poisons, compound parenthesised, missing sources unknown) plus native_work tests.

## How it was run

cargo test -p nexus-runtime --lib -- grow_nxm native_work

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 19.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143201Z_licence_2d2aace`
