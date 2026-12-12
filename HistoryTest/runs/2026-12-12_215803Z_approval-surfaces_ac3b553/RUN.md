# 2026-12-12_215803Z_approval-surfaces_ac3b553 — NTI-69 after merging main: claude-rust-core tests (write approval diff + plan-file auto-approval from NTI-49 combined)

- **Date (UTC) / duration:** 2026-12-12T21:58:03Z / 69.1 s
- **Requested by / task or thread:** NTI-69 approval-surface audit
- **Commit / branch / PR:** ac3b55335ce451713dbac627a300ad6e9325613e / not recorded
- **Area / components under test:** approval-surfaces (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run of claude-rust-core after merging origin/main, where NTI-49 (plan files) changed the same FILE approval line as NTI-69; the merged line keeps both (the diff detail, and plan files skip the question).

## How it was run

cargo test -p claude-rust-core -j 2 in claude-rust/ at the merge commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 450, failed 0, skipped 2 (tests); exit code 0; duration 69.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215803Z_approval-surfaces_ac3b553`
