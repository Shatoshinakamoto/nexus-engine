# 2026-12-21_065051Z_share_4ca6586 — nexus-share CSH-12/13 + nexus-swarm share.community

- **Date (UTC) / duration:** 2026-12-21T06:50:51Z / 43.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4ca65867907deb0b365c68d6a6e3e4a8cbd29ad8 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

fmt/clippy/tests for nexus-share (53 unit + Kubo vector), real CLI seed, multi-peer fetch with a tampered peer store, resume, leases and availability; nexus-swarm full test suite and clippy; nexus-runtime cargo check --tests

## How it was run

bash scripts/real/csh_fetch_lease_check.sh && cargo test -p nexus-swarm && cargo clippy -p nexus-swarm --all-targets -- -D warnings && cargo check -p nexus-runtime --tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 214, failed 0, skipped 0 (tests); exit code 0; duration 43.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4ca65867907d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_065051Z_share_4ca6586`
