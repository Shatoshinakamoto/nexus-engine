# 2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0 — NT-08 relay exchange + NT-10 proof-of-work on adverts

- **Date (UTC) / duration:** 2026-12-07T20:59:31Z / 60.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d4791e0d1bed6334f26d3c1ca7ab930f8ab71322 (plus uncommitted changes) / not recorded
- **Area / components under test:** nt08-nt10-relay-pow (integration test)
- **Machine:** cloud container

## What was tested and why

work.rs stamps, advert optional work field, PeerTable min_peer_work_bits, swarm settings; network_training_relay_lab (relay-only nodes exchange a signed DP update via NEXUS rendezvous + relay, verified at B; unstamped node ignored by nodes that require stamps, seen by one that does not); full nexus-swarm suite; network-training labs

## How it was run

cargo test --release -p nexus-swarm; cargo test --release -p nexus-runtime --test network_training_relay_lab --test network_training_lab --test network_training_sybil_lab --test swarm_routes

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 121, failed 0, skipped 0 (tests); exit code 0; duration 60.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d4791e0d1bed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0`
