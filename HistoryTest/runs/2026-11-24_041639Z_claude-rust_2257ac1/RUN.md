# 2026-11-24_041639Z_claude-rust_2257ac1 — claude-rust parity tests against the TypeScript rules (12 tests) with the dialog layout

- **Date (UTC) / duration:** 2026-11-24T04:16:39Z / 0.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Rust core gives the same answers as the TypeScript code for claude-rust/parity/fixtures.json. New: the dialogLayout section, 143 cases of layoutDialogDetail (wrapping at spaces and hard cuts, surrogate pairs at the cut, control and direction characters, page boundaries and the 8-page limit), and uncut sensitive strings in the settings change labels.

## How it was run

cargo test -p claude-rust-core --test parity in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041639Z_claude-rust_2257ac1`
