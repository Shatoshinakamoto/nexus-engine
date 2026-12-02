# 2026-12-02_005554Z_desktop-network-training_74de6ba — NT-09 claude-rust core tests and parity

- **Date (UTC) / duration:** 2026-12-02T00:55:54Z / 4.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74de6baa / claude/project-thread-ys5ujq
- **Area / components under test:** desktop-network-training (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib tests (bridge, describe, endpoints) and the TypeScript/Rust parity test after regenerating fixtures

## How it was run

generate-fixtures --check, then cargo test in claude-rust/core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 186, failed 0, skipped 0 (tests); exit code 0; duration 4.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `74de6baa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005554Z_desktop-network-training_74de6ba`
