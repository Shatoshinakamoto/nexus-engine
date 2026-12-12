# 2026-12-12_220506Z_claude-rust_ece2f5a — NTI-75 Teach a file: claude-rust core lib + parity tests, claude-ui tests + typecheck

- **Date (UTC) / duration:** 2026-12-12T22:05:06Z / 96.8 s
- **Requested by / task or thread:** NTI-75 thread
- **Commit / branch / PR:** ece2f5a86ca7fa25d0ec24219e7b9ca89509d358 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

catdb.teachFile bridge method (refusals before any request, body sent to catdb teach, no content in Activity), method/cap lists, endpoint allow-lists with the new document keys, parity with the TypeScript rules

## How it was run

cargo test -p claude-rust-core --lib; cargo test --test parity; claude-ui npm run typecheck && npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 482, failed 0, skipped 0 (tests); exit code 0; duration 96.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ece2f5a86ca7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_220506Z_claude-rust_ece2f5a`
