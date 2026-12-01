# 2026-12-01_093818Z_swarm_062173e — SWM-14 transport: blob topics, full nexus-swarm suite, clippy

- **Date (UTC) / duration:** 2026-12-01T09:38:18Z / 27.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 062173eeed380b4c5d65e98d6f18eb7311a065f6 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Blob topics for .nxz training updates: unit tests (domain-separated topic ids, request bounds, share_nxu gate, caps, have-list parser limits) and topic lab (3 managers over LAN multicast: 9 MiB update reaches both subscribers once with the sender key, second update delivered, own blobs not echoed; nothing without share_nxu; a peer serving altered bytes is struck out and nothing unverified is delivered), plus every earlier nexus-swarm test.

## How it was run

cargo test on the cloud container; loopback UDP and LAN multicast TTL 1 only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 79, failed 0, skipped 0 (tests); exit code 0; duration 27.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_093818Z_swarm_062173e`
