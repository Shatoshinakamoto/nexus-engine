# 2026-11-23_231211Z_claude-rust_7ceaacf — claude-rust core crate unit tests (129 tests) with the setup host

- **Date (UTC) / duration:** 2026-11-23T23:12:11Z / 3.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every module of the claude-rust core crate. New: setup.rs (the shared wizard rules), studio_import.rs (the Studio and other-variant mapping), setup_host.rs (programs found only where the wizard looks; the engine state file must be the person's own SQLite file; on Windows inside the user folder with links resolved; the Studio import offers the engine state only after the disk checks; capped files and allow-listed sources; the other variant's engine state checked again; Ollama asked on loopback with limits and its problems in plain words; where Studio and the Electron variant keep their files), and in supervisor.rs nothing starts by itself before setup is done, a refused engine state file keeps the proxy stopped, a stop or shutdown returns only after pids.json is up to date, and a stop whose exit never comes keeps the record for the next launch.

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (dependencies from Cargo.lock). Supervisor tests use tokio's paused clock and a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 129, failed 0, skipped 0 (tests); exit code 0; duration 3.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231211Z_claude-rust_7ceaacf`
