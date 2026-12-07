# 2026-12-07_205418Z_claude-rust_4614edb — CWF-9 export button: coord.export bridge method

- **Date (UTC) / duration:** 2026-12-07T20:54:18Z / 55.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4614edbf / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib tests (incl. coord_export_asks_and_writes_into_the_projects_folder) + parity test with regenerated fixtures

## How it was run

cargo test -p claude-rust-core --lib; cargo test -p claude-rust-core --test parity

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See log

passed 354, failed 0, skipped 0 (tests); exit code 0; duration 55.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4614edbf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205418Z_claude-rust_4614edb`
