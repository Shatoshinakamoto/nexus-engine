# 2026-12-01_083419Z_swarm_8f251da — SWM-7 discovery: LAN multicast, rendezvous, peer exchange

- **Date (UTC) / duration:** 2026-12-01T08:34:19Z / 10.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8f251dad73abf04432060fd8021cd88699bdec6d / claude/project-thread-u4polm
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-swarm unit tests (peer table verify/replay/own-advert/cap, persistent advert counter incl. clock step back, LAN and lookup wire parsers) and the discovery lab: two nodes find each other over real LAN multicast on this host's interface and open an authenticated session from the advert alone; with consent off nothing is announced (no advert even built); a rendezvous introduces two nodes that know only the rendezvous, reports the observed address, refuses registering another node's advert, ignores replays and answers nothing without consent; a node's peer-exchange directory answers from what it heard and refuses registration; a fake directory's tampered advert is dropped while the genuine one is kept. Plus all earlier swarm tests and clippy.

## How it was run

cargo test in the cloud container (multicast TTL 1 on the container interface, loopback UDP)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 66, failed 0, skipped 0 (tests); exit code 0; duration 10.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_083419Z_swarm_8f251da`
