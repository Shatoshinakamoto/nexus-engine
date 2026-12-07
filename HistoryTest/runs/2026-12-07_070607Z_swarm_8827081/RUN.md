# 2026-12-07_070607Z_swarm_8827081 — SWM-17: .nxn profile sharing over swarm topics

- **Date (UTC) / duration:** 2026-12-07T07:06:07Z / 22.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8827081d / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Profile topics (own id domain, share.nxn switch, 4 MiB cap), denial without existence oracle, runtime verify_received (trusted key + base digest) with strikes; plus the whole nexus-swarm suite and runtime swarm tests for regressions.

## How it was run

Cloud container, loopback UDP + LAN multicast TTL 1, synthetic GGUF compiled to .nexus; no internet.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 114, failed 0, skipped 0 (tests); exit code 0; duration 22.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd crates/nexus-swarm && cargo test; cd ../nexus-runtime && cargo test --test swarm_profile_lab --test network_training_lab --test swarm_stage_lab && cargo test --lib swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070607Z_swarm_8827081`
