# 2026-12-12_130839Z_swarm_ca1a408 — PRC-33/35/37: ring scheduler, expert-sharded MoE stages, robust aggregation of several trainers

- **Date (UTC) / duration:** 2026-12-12T13:08:39Z / 9.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ca1a40836067567378a44af14fd7c3eb85b3c75d / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

SWM-16 ring scheduler (nexus_swarm::ring + StagedGeneration::set_ring), SWM-17 expert-sharded MoE stages (stage type 44, engine ExpertOffload, swarm_experts), SWM-19 robust per-target aggregation of several trainers (swarm_train_agg over aggregate.rs); regression of nexus-swarm lib, swarm_stage_lab, nns_moe, cube_moe_batch

## How it was run

bash script running cargo test for each suite on loopback QUIC nodes in one container (CARGO_INCREMENTAL=0)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 123, failed 0, skipped 0; exit code 0; duration 9.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash target/swarm_evidence_prc.sh (cargo test -p nexus-swarm --lib; -p nexus-runtime --lib swarm_train_agg; --test swarm_shard_ring_lab; --test swarm_stage_lab; --test nns_moe; --test cube_moe_batch)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130839Z_swarm_ca1a408`
