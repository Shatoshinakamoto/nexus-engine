# 2026-12-05_143145Z_swarm_6d9c684 — SWM-13 cloud: real Qwen3-0.6B Q8_0 GGUF shared directly and through a NEXUS relay

- **Date (UTC) / duration:** 2026-12-05T14:31:45Z / 551.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6d9c6845ffa4b9cab992d26b9fe9e9649158f84e (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

A real 610 MiB GGUF (Qwen/Qwen3-0.6B-GGUF Q8_0, sha256 9465e63a...b031) is seeded by one lab swarm manager, fetched by a second over direct sessions and by a third through a relay only; both copies byte-identical, same swarm id, same 12 greedy tokens natively. Model file not committed (name, source and digest recorded).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 551.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_SWARM_REAL_GGUF=/abs/Qwen3-0.6B-Q8_0.gguf cargo test --release -p nexus-runtime --test swarm_real_model -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143145Z_swarm_6d9c684`
