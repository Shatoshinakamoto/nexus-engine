# 2026-12-07_043256Z_claude-rust-coord-e2e_f682042 — two-thread MCP end-to-end of coordinator workflows

- **Date (UTC) / duration:** 2026-12-07T04:32:56Z / 0.2 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF)
- **Commit / branch / PR:** f68204277c1dad224332bd0bb5cc3e37b5a30b98 / not recorded
- **Area / components under test:** claude-rust-coord-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Real nexus-develop binary: person sets up a project, then three MCP processes (coordinator + two workers bound with --thread=) share one PC resource, relay person words, hand off the PC, post a directive and export project memory. Measures that a waiting thread learns of its turn on its next call with zero polling calls.

## How it was run

cargo build --bin nexus-develop; python3 scripts/coord_e2e.py claude-rust/target/debug/nexus-develop (fresh temporary data folder)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f68204277c1d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_043256Z_claude-rust-coord-e2e_f682042`
