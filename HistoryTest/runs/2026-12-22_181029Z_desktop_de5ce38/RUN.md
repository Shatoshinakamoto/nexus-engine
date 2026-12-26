# 2026-12-22_181029Z_desktop_de5ce38 — Desktop core after joining main again: community items beside the new settings import (CSH-46, CSH-48)

- **Date (UTC) / duration:** 2026-12-22T18:10:29Z / 129.9 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** de5ce38c0dca011c63e05fdb2d5778a9e29e21d8 / main
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Main changed the bridge of the desktop core (settings import: the saved change is the allowed change) while this work was finished; both changes touch bridge.rs. The whole core is tested again on the joined tree.

## How it was run

cargo test --locked -p claude-rust-core inside claude-rust/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are in the summary.

passed 723, failed 0, skipped 19 (tests); exit code 0; duration 129.9 s.

## Failures and analysis

none expected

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181029Z_desktop_de5ce38`
