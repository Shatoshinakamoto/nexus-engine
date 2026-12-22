# 2026-12-22_174522Z_desktop_45dc2be — Desktop core with community items: bridge, questions, command line (CSH-46, CSH-48)

- **Date (UTC) / duration:** 2026-12-22T17:45:22Z / 59.1 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

All tests of claude-rust-core: the new actions to use, stop and remove community items, the native questions that name the item, its address, the model and what changes, the management token staying on this computer, nexus share installed / use / stop / remove, and everything else in the crate on the joined tree.

## How it was run

cargo test --locked -p claude-rust-core, compiler 1.100.1, debug build, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the log. Ignored tests need a screen, a keyring or Windows.

passed 720, failed 0, skipped 19 (tests); exit code 0; duration 59.1 s.

## Failures and analysis

See the log; the run is marked fail when any test fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

In claude-rust/: cargo test --locked -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174522Z_desktop_45dc2be`
