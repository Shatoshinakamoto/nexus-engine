# 2026-12-13_010019Z_claude-rust_431ded7 — claude-rust-core lib + parity after NTI-38 branch reader

- **Date (UTC) / duration:** 2026-12-13T01:00:19Z / 63.0 s
- **Requested by / task or thread:** NTI-38
- **Commit / branch / PR:** 431ded73ca0bb2d83c13df6422ced6260a5409ba / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-rust-core library suite and the parity test after adding audit_kit::git_branch and the branch field of quality.head. New unit test git_branch_reads_head_only_and_refuses_odd_names (detached HEAD, tags, traversal, spaces, empty, trailing slash, double slash, a bidi override, an over-long name and a linked HEAD all give no branch); the bridge test audit_plan_reads_only_attached_folders checks null without .git and main with ref: refs/heads/main.

## How it was run

cargo test -p claude-rust-core --lib --test parity (debug, -j 2).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 525, failed 0, skipped 4 (tests); exit code 0; duration 63.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_010019Z_claude-rust_431ded7`
