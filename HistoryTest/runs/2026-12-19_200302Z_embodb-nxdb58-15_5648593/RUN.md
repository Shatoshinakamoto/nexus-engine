# 2026-12-19_200302Z_embodb-nxdb58-15_5648593 — NXDB-58.15 swarm sharing on the NXDB backend: two-node lab + regressions

- **Date (UTC) / duration:** 2026-12-19T20:03:02Z / 128.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 56485934807f1e28d6b2cb2253b92d6f380c406d / not recorded
- **Area / components under test:** embodb-nxdb58-15 (integration test)
- **Machine:** cloud container

## What was tested and why

EMB-15 swarm share with backend nxdb (nexus-database 261e82d nxdb debug binary): two nodes over the real nexus-swarm transport on loopback/LAN multicast TTL 1; NXDB to NXDB, NXDB to embodb, embodb to NXDB imports; deny-by-default, strike and no-reshare rules; plus the embodb swarm lab and both HTTP agent-flow tests as regressions.

## How it was run

cargo test with NXDB_BIN set to an absolute nxdb binary built from nexus-database 261e82d (cargo build -p nxdb).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 128.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd nexus-database && cargo build -p nxdb; export NXDB_BIN=$PWD/target/debug/nxdb; cd ../nexus-engine && cargo test --offline -p nexus-runtime --test embodb_swarm_lab_nxdb --test embodb_swarm_lab --test embodb_http_nxdb --test embodb_http

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_200302Z_embodb-nxdb58-15_5648593`
