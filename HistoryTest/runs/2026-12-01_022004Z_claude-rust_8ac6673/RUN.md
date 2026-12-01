# 2026-12-01_022004Z_claude-rust_8ac6673 — claude-rust-core suite with chat.inject (MPI-12)

- **Date (UTC) / duration:** 2026-12-01T02:20:04Z / 4.8 s
- **Requested by / task or thread:** MPI mid-prompt injection
- **Commit / branch / PR:** 8ac6673bf55eb796352040ca473aa76ee31bd0d0 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Desktop shell tests after adding chat.inject, inject-ready/injected events and the regenerated parity fixtures.

## How it was run

cargo test -p claude-rust-core in claude-rust/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 184, failed 0, skipped 0 (tests); exit code 0; duration 4.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8ac6673bf55e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022004Z_claude-rust_8ac6673`
