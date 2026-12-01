# 2026-12-01_092042Z_swarm_78bddd0 — SWM-9 after merging main (#405): swarm suite and runtime swarm tests

- **Date (UTC) / duration:** 2026-12-01T09:20:42Z / 291.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 78bddd08b57284b06edb9e9538ba3f8cfe8267e9 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Re-run of the SWM-9 tests after merging main (NNS-13 touched server.rs) before merging PR #404.

## How it was run

cargo test on the cloud container; loopback and LAN multicast only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 81, failed 0, skipped 0 (tests); exit code 0; duration 291.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm && cargo test -p nexus-runtime --test swarm_routes && cargo test -p nexus-runtime --lib swarm_

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_092042Z_swarm_78bddd0`
