# 2026-12-07_073902Z_swarm_17cae8d — SWM-11: chat messages and seeded sampling on split generation

- **Date (UTC) / duration:** 2026-12-07T07:39:02Z / 228.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 17cae8d8 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

StagedGeneration::generate with the runtime sampler: synthetic split with temperature/top-k/top-p/repetition penalty equals a local session for two seeds; real Qwen3-0.6B chat messages (model template) sampled with seed equal local; earlier greedy, three-way and batched long-prompt checks; generate route body checks (messages, roles, sizes, sampling ranges).

## How it was run

Cloud container, release build, loopback QUIC; model Qwen3-0.6B-Q8_0.gguf (not in repo, 639446688 bytes).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 228.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_SWARM_REAL_GGUF=<Qwen3-0.6B-Q8_0.gguf> cargo test --release --test swarm_stage_lab -- --nocapture; cargo test --release --lib swarm

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073902Z_swarm_17cae8d`
