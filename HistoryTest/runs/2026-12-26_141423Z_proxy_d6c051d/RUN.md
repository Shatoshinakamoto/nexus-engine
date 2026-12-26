# 2026-12-26_141423Z_proxy_d6c051d — nexus-audit, nexus-router9 and nexus-proxy: all tests

- **Date (UTC) / duration:** 2026-12-26T14:14:23Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d6c051d046372e8986081203d6dfa44a5af2db33 / claude/project-thread-8ifzon
- **Area / components under test:** proxy (unit test)
- **Machine:** cloud container

## What was tested and why

Isolated audits, approvals, Decepticon route, router prices, limits, keys and orders, and everything else in the three crates.

## How it was run

cargo test -p nexus-proxy -p nexus-router9 -p nexus-audit --no-fail-fast, Rust 1.100.1. Clippy with -D warnings and rustfmt are clean.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

751 pass, 0 fail, 15 ignored by design (real kernel, real models).

passed 751, failed 0, skipped 15.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d6c051d04637` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/engine-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141423Z_proxy_d6c051d`
