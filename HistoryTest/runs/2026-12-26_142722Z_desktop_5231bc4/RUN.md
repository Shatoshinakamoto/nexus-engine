# 2026-12-26_142722Z_desktop_5231bc4 — Desktop core and terminal program (CSH-28, 47, 50, 54, 57)

- **Date (UTC) / duration:** 2026-12-26T14:27:22Z / 83.9 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of claude-rust-core: action tables, the confirmation texts, parity with the TypeScript tables, and the terminal commands for community items.

## How it was run

cargo test, dev profile, pinned compiler.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the test summaries in the log.

passed 741, failed 0, skipped 20 (tests); exit code 0; duration 83.9 s.

## Failures and analysis

See the log.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test --locked -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142722Z_desktop_5231bc4`
