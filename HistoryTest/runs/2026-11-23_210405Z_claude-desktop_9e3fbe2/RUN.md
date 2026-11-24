# 2026-11-23_210405Z_claude-desktop_9e3fbe2 — Other PR 4b development runs on uncommitted code whose output was not kept (not evidence)

- **Date (UTC) / duration:** 2026-11-23T21:04:05Z / 7367.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 9e3fbe2bb9bf585646c50cd02483d84b31a670ab / claude/project-thread-4nhwej
- **Area / components under test:** claude-desktop (manual test)
- **Machine:** cloud container

## What was tested and why

Runs made while PR 4b was written, between 9e3fbe2 and 7ceaacf, whose output was not saved: the claude-ui unit tests and type checks; the Electron unit tests, among them one run with 124 of 125 passed (the auto-start test waited one event-loop turn, too short once pids.json writes became real file I/O; the test now waits up to 100 turns for the spawn, and that one test passed when rerun three times); the Rust core, parity and app tests, clippy and rustfmt (rustfmt reported formatting in the supervisor tests, fixed with cargo fmt --all); the parity fixtures generator; two release builds of the Tauri app (their short logs are kept here: 3m 33s and 3m 12s, both exit 0); and screenshot walks of the wizard in the scratch folder used to review its look. Ran on uncommitted PR 4b changes on top of 9e3fbe2 (the commit line names that base), before commit 7ceaacf; the code it ran is not in any commit, so this run cannot be reproduced exactly.

## How it was run

Interactive development commands in the cloud container. The date and duration are the span from the commit time of 9e3fbe2 to that of 7ceaacf, not one run. Only the two build logs were kept.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; duration 7367.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

Ran on uncommitted code and most of the output was not kept, so these results cannot be tied to a commit or checked. Kept as the record of what was run and found; the committed code is verified by the runs at 7ceaacf.

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tauri-release-build-2.log`: log of the run
- `logs/tauri-release-build.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_210405Z_claude-desktop_9e3fbe2`
