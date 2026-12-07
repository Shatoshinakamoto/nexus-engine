# 2026-12-07_064044Z_swarm_f203b5c — SWM-11 stages across two nodes: synthetic + real Qwen3-0.6B same tokens, scopes, injection

- **Date (UTC) / duration:** 2026-12-07T06:40:44Z / 328.8 s
- **Requested by / task or thread:** SWM-11 distributed inference
- **Commit / branch / PR:** f203b5cdee4d8b59096b0b7f1edde81d39594549 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Distributed sliced inference across peers: layers split between the requesting node and a peer stage over a real swarm session give the local greedy tokens, also with a mid-answer injection; scope trusted refuses an unknown peer, scope all serves it with one audit entry; the manager finds the stage peer by swarm id at a rendezvous; a node with inference off serves none.

## How it was run

cargo test -p nexus-swarm; -p nexus-runtime --lib swarm; --test swarm_stage_lab; real model Qwen3-0.6B-Q8_0.gguf (639,446,688 bytes) with NEXUS_SWARM_REAL_GGUF, release, split 14/28 layers, loopback lab sessions.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 108, failed 0, skipped 0 (tests); exit code 0; duration 328.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f203b5cdee4d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_064044Z_swarm_f203b5c`
