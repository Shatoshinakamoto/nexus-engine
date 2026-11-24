# 2026-11-24_033700Z_claude-rust_14fc234 — claude-rust core crate unit tests (130 tests) with the folder walk for the engine state file

- **Date (UTC) / duration:** 2026-11-24T03:37:00Z / 0.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every module of the claude-rust core crate at the commit with the review fixes. New in setup_host.rs: every_folder_above_the_engine_state_is_checked_and_links_on_the_way_are_refused (a folder above the file with mode 777 or 770 refused and named, 1777 accepted, a path through a symbolic link refused, // and /./ not taken for links) and drive-letter paths refused on POSIX as not absolute; in bridge.rs a program path longer than 200 characters is refused before any dialog (CWE-451). Test folders are now real paths (fsutil::test_dir).

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (dependencies from Cargo.lock). Supervisor tests use tokio's paused clock and a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 129, failed 1, skipped 0 (tests); exit code 101; duration 0.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033700Z_claude-rust_14fc234`
