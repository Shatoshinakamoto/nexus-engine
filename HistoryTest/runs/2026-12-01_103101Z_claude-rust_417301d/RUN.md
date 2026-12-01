# 2026-12-01_103101Z_claude-rust_417301d — claude-rust core tests after the native-injection announcement (MPI-12)

- **Date (UTC) / duration:** 2026-12-01T10:31:01Z / 3.5 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-12
- **Commit / branch / PR:** 417301d32f1f2ad1dae011e13f63db9c9a38f04d / claude/project-thread-i2euww
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-rust core library tests, after chat.rs learned to announce native injections from nexus_injections_applied, plus the new test injections_are_announced_once_and_capped.

## How it was run

cargo test -p claude-rust-core --lib in claude-rust/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 172, failed 0, skipped 0 (tests); exit code 0; duration 3.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `417301d32f1f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_103101Z_claude-rust_417301d`
