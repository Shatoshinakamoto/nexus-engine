# 2026-12-01_090814Z_swarm_3a9fd15 — SWM-9 swarm manager (final): nexus-swarm suite, manager labs, runtime swarm tests, clippy

- **Date (UTC) / duration:** 2026-12-01T09:08:14Z / 8.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3a9fd15d0fc98a14c52e414167479374c19ed282 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Swarm manager (SWM-9) after switching shared GGUF manifests to the SWM-4 builder: 3-node LAN lab (join, fetch, first seeder leaves, leave on delete), rendezvous lab with pinned key and cumulative disk cap, kill switch lab, runtime serve end-to-end (auto-join GGUF model, fetch route checks, kill), GGUF manifest unit tests, and every earlier nexus-swarm test. Supersedes run 2026-12-01_090447Z_swarm_12e230e for the final commit.

## How it was run

cargo test on the cloud container; loopback UDP and LAN multicast with TTL 1 only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 81, failed 0, skipped 0 (tests); exit code 0; duration 8.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_090814Z_swarm_3a9fd15`
