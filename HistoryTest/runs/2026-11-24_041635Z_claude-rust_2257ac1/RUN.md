# 2026-11-24_041635Z_claude-rust_2257ac1 — claude-rust core crate unit tests (134 tests) with paged confirmations and the approvals inbox

- **Date (UTC) / duration:** 2026-11-24T04:16:35Z / 3.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every module of the claude-rust core crate at the PR 4c commit. New in approvals.rs: paged questions with the allow button on the last page, a too-long request refused, and the inbox listing and declining waiting confirmations; in bridge.rs the_approvals_inbox_lists_and_declines_only_ids_the_app_made; in supervisor.rs adopted and keep.

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (dependencies from Cargo.lock). Supervisor tests use tokio's paused clock and a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 134, failed 0, skipped 0 (tests); exit code 0; duration 3.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2257ac13401b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041635Z_claude-rust_2257ac1`
