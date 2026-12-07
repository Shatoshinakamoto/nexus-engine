# 2026-12-07_224147Z_p2p-node_732daff — P2P B2: node setup routes; real P2P-AI Go node (P2P-AI 0016d9bb) accepts the config and runs under the supervisor

- **Date (UTC) / duration:** 2026-12-07T22:41:47Z / 2.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 732daff9539552c9fe717ec19c236bae6d29e0e7 (plus uncommitted changes) / not recorded
- **Area / components under test:** p2p-node (integration test)
- **Machine:** cloud container

## What was tested and why

p2p_node_setup unit tests, p2p_node_routes live HTTP test, the two ignored tests against a Go node built from P2P-AI 0016d9bb (go build ./cmd/p2pnode), claude-ui full suite, claude-rust-core full suite

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 1, skipped 0 (tests); exit code 101; duration 2.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `732daff95395` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_224147Z_p2p-node_732daff`
