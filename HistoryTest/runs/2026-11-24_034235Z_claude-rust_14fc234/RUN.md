# 2026-11-24_034235Z_claude-rust_14fc234 — Rust core unit tests 40 times with both race fixes: development run on uncommitted code

- **Date (UTC) / duration:** 2026-11-24T03:42:35Z / 145.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, development runs of the review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Both fixes of the racing tests (fsutil::test_script, the port kept bound). Ran on uncommitted changes on top of 14fc234 (the commit line names that base); they became commit 582c3d0 unchanged, so the recorded runs at 582c3d0 are the reproducible evidence.

## How it was run

One log per step in logs/, exit codes and the test result line of every run in status.txt.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

rustfmt and clippy clean; 40 of 40 core runs passed 130 of 130.

passed 40, failed 0, skipped 0; duration 145.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

40 runs, no failure. The counts are runs of the suite, not tests.

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rust-clippy.log`: log of the run
- `logs/rust-core-1.log`: log of the run
- `logs/rust-core-10.log`: log of the run
- `logs/rust-core-11.log`: log of the run
- `logs/rust-core-12.log`: log of the run
- `logs/rust-core-13.log`: log of the run
- `logs/rust-core-14.log`: log of the run
- `logs/rust-core-15.log`: log of the run
- `logs/rust-core-16.log`: log of the run
- `logs/rust-core-17.log`: log of the run
- `logs/rust-core-18.log`: log of the run
- `logs/rust-core-19.log`: log of the run
- `logs/rust-core-2.log`: log of the run
- `logs/rust-core-20.log`: log of the run
- `logs/rust-core-21.log`: log of the run
- `logs/rust-core-22.log`: log of the run
- `logs/rust-core-23.log`: log of the run
- `logs/rust-core-24.log`: log of the run
- `logs/rust-core-25.log`: log of the run
- `logs/rust-core-26.log`: log of the run
- `logs/rust-core-27.log`: log of the run
- `logs/rust-core-28.log`: log of the run
- `logs/rust-core-29.log`: log of the run
- `logs/rust-core-3.log`: log of the run
- `logs/rust-core-30.log`: log of the run
- `logs/rust-core-31.log`: log of the run
- `logs/rust-core-32.log`: log of the run
- `logs/rust-core-33.log`: log of the run
- `logs/rust-core-34.log`: log of the run
- `logs/rust-core-35.log`: log of the run
- `logs/rust-core-36.log`: log of the run
- `logs/rust-core-37.log`: log of the run
- `logs/rust-core-38.log`: log of the run
- `logs/rust-core-39.log`: log of the run
- `logs/rust-core-4.log`: log of the run
- `logs/rust-core-40.log`: log of the run
- `logs/rust-core-5.log`: log of the run
- `logs/rust-core-6.log`: log of the run
- `logs/rust-core-7.log`: log of the run
- `logs/rust-core-8.log`: log of the run
- `logs/rust-core-9.log`: log of the run
- `logs/rust-fmt.log`: log of the run
- `logs/status.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 40 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_034235Z_claude-rust_14fc234`
