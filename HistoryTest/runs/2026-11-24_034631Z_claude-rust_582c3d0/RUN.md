# 2026-11-24_034631Z_claude-rust_582c3d0 — claude-rust parity tests against the TypeScript rules (12 tests)

- **Date (UTC) / duration:** 2026-11-24T03:46:31Z / 2.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, racing unit tests fixed
- **Commit / branch / PR:** 582c3d0f6ede7b0a1be0c5072469e1fefd00dd37 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Rust core gives the same answers as the TypeScript code for claude-rust/parity/fixtures.json; unchanged by this commit, run again so the Rust test suites are recorded at it.

## How it was run

cargo test -p claude-rust-core --test parity in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `582c3d0f6ede` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_034631Z_claude-rust_582c3d0`
