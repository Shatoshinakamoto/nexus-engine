# 2026-12-07_044535Z_claude-rust-coord-e2e_eeabca5 — two-thread MCP end-to-end (final commit)

- **Date (UTC) / duration:** 2026-12-07T04:45:35Z / 0.2 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-9)
- **Commit / branch / PR:** eeabca54582d88e995e5ce80bbd1eb4c95a96dbc / not recorded
- **Area / components under test:** claude-rust-coord-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/coord_e2e.py against the real nexus-develop binary on the CWF-9 commit.

## How it was run

cargo build --bin nexus-develop; python3 scripts/coord_e2e.py claude-rust/target/debug/nexus-develop

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `eeabca54582d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_044535Z_claude-rust-coord-e2e_eeabca5`
