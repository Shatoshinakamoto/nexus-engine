# 2026-12-06_053943Z_claude-rust_af139a2 — claude-rust core tests after Develop connectors (DEV-25..28)

- **Date (UTC) / duration:** 2026-12-06T05:39:43Z / 4.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** af139a255cb9456c691bbbf594e97bfbaba36082 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

All claude_rust_core tests, including new github/web/remote-chat unit tests and bridge tests for the fixed GitHub host, web search/page rules (public addresses, redirects) and connections.complete asking once.

## How it was run

cargo test -q in claude-rust/core on the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 212, failed 0, skipped 0 (tests); exit code 0; duration 4.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `af139a255cb9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_053943Z_claude-rust_af139a2`
