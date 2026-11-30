# 2026-11-30_082534Z_aggregator_c960ea0 — NT-04 local robust aggregator

- **Date (UTC) / duration:** 2026-11-30T08:25:34Z / 19.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c960ea0 / claude/project-thread-ys5ujq
- **Area / components under test:** aggregator (unit test)
- **Machine:** cloud container

## What was tested and why

aggregate.rs unit tests (each method with 30 % crafted bad updates stays near the honest mean; Multi-Krum drops them; clipping; trust weighting; one update per peer; layout; refusals; rank-r refactor; helpers), nxu verified_deltas, tests/aggregate_cli.rs (inbox with junk, tampered copy, link, crafted update; output re-verified), nxu_cli

## How it was run

cargo test -p nexus-runtime --lib aggregate nxu -- --nocapture; --test aggregate_cli --test nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 26, failed 0, skipped 0 (tests); exit code 0; duration 19.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c960ea0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_082534Z_aggregator_c960ea0`
