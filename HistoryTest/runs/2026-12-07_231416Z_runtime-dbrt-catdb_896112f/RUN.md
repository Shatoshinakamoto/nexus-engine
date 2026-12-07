# 2026-12-07_231416Z_runtime-dbrt-catdb_896112f — After merging main: catdb crate, runtime .dbrt/catdb HTTP tests, desktop shell core + parity

- **Date (UTC) / duration:** 2026-12-07T23:14:16Z / 160.4 s
- **Requested by / task or thread:** thread: Add .dbrt database model format to desktop
- **Commit / branch / PR:** 896112f7c74f540cdd3417b4d4e336f309ae984b / not recorded
- **Area / components under test:** runtime-dbrt-catdb (integration test)
- **Machine:** cloud container

## What was tested and why

Re-run of the new tests after merging origin/main (conflicts in action lists, docs, generated files).

## How it was run

cargo test -p nexus-catdb; cargo test -p nexus-runtime --test convert_dbrt_catdb_http; cargo test -p claude-rust-core (claude-rust); parity --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 389, failed 0, skipped 0 (tests); exit code 0; duration 160.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `896112f7c74f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_231416Z_runtime-dbrt-catdb_896112f`
