# 2026-12-07_064245Z_claude-rust-coord-e2e_4d9966d — CWF-12 reply budget: coord unit tests + 3-process MCP e2e

- **Date (UTC) / duration:** 2026-12-07T06:42:45Z / 43.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4d9966df7bf52661536cae6e28d4aa5927a885df (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust-coord-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Reply budget (owner habit O10): progress replies to the person are limited per thread until the person writes; results, blockers, questions pass

## How it was run

cargo test --lib coord:: then scripts/coord_e2e.py against the built nexus-develop

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 1; duration 43.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `4d9966df7bf5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_064245Z_claude-rust-coord-e2e_4d9966d`
