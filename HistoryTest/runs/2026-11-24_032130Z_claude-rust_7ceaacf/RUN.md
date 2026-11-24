# 2026-11-24_032130Z_claude-rust_7ceaacf — Rust core and parity tests after the folder walk: early development run on uncommitted code

- **Date (UTC) / duration:** 2026-11-24T03:21:30Z / 30.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, development runs of the review fixes
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The first run of the Rust tests after the engine state folder walk was ported to Rust. Ran on uncommitted changes on top of 7ceaacf (the commit line names that base); they became commit 14fc234 unchanged, so the recorded runs at 14fc234 are the reproducible evidence. The start time is approximate (the log was written at 03:22:02Z); only the end of the output was kept.

## How it was run

The three commands in one shell, output to one log, as root in the cloud container.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

rustfmt clean; core unit 130 of 130; parity 12 of 12 (from the log).

passed 142, failed 0, skipped 0; duration 30.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

All tests passed (see the log).

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dev-rust-tests-1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_032130Z_claude-rust_7ceaacf`
