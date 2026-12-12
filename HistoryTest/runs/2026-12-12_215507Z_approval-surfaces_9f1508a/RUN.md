# 2026-12-12_215507Z_approval-surfaces_9f1508a — NTI-69: claude-rust-core tests after the approval-surface fixes (terminal escapes dropped, write diffs, full commands in

- **Date (UTC) / duration:** 2026-12-12T21:55:07Z / 60.7 s
- **Requested by / task or thread:** NTI-69 approval-surface audit
- **Commit / branch / PR:** 9f1508a81c86fedd85d4264e1e5ee8f3cc80cb06 / not recorded
- **Area / components under test:** approval-surfaces (unit test)
- **Machine:** cloud container

## What was tested and why

Unit and integration tests of claude-rust-core after the NTI-69 fixes: terminal_safe strips control and bidi characters from approval text, FILE approvals show a line diff, the check dialog shows program and arguments first, connector dialogs show the whole command. New tests: approvals_show_the_change_and_print_no_escapes, connector_dialog_shows_the_whole_command_line.

## How it was run

cargo test -p claude-rust-core -j 2 (debug, no debug info) in claude-rust/. nexus-browse label change compile-checked separately with cargo build -p nexus-proxy --bin nexus-browse (rc 0).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 406, failed 0, skipped 1 (tests); exit code 0; duration 60.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215507Z_approval-surfaces_9f1508a`
