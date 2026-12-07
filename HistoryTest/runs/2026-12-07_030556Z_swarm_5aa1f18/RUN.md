# 2026-12-07_030556Z_swarm_5aa1f18 — nexus-swarm suite + runtime swarm unit tests with NEXUS_SWARM_PRIVATE_SERVERS

- **Date (UTC) / duration:** 2026-12-07T03:05:56Z / 20.7 s
- **Requested by / task or thread:** SWM-13 private servers switch
- **Commit / branch / PR:** 5aa1f188d0468ffbae91ffa4eed78cc3f38010f5 / not recorded
- **Area / components under test:** swarm (unit test)
- **Machine:** cloud container

## What was tested and why

Dev-only switch that lets key-pinned rendezvous/relay servers sit at private LAN addresses (needed for the two-NAT run on one PC).

## How it was run

cargo test -p nexus-swarm; cargo test -p nexus-runtime --lib swarm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 101, failed 0, skipped 0 (tests); exit code 0; duration 20.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5aa1f188d046` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_030556Z_swarm_5aa1f18`
