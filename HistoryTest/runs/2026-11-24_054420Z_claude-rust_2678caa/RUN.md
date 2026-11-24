# 2026-11-24_054420Z_claude-rust_2678caa — claude-rust fmt, clippy and core unit tests (134) at 2678caa (Linux)

- **Date (UTC) / duration:** 2026-11-24T05:44:20Z / 4.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows fixes of PR 4
- **Commit / branch / PR:** 2678caad5560480b969b69d0753182ce48ef2cd6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Rust workspace after the last Windows test fix (bridge setup test checkout path).

## How it was run

cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p claude-rust-core --lib, through bash -c.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 134, failed 0, skipped 0 (tests); exit code 0; duration 4.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2678caad5560` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_054420Z_claude-rust_2678caa`
