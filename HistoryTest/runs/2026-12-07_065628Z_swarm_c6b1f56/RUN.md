# 2026-12-07_065628Z_swarm_c6b1f56 — SWM-11: generate route, two-peer splits, real Qwen3-0.6B three-way

- **Date (UTC) / duration:** 2026-12-07T06:56:28Z / 39.2 s
- **Requested by / task or thread:** SWM-11 part 2
- **Commit / branch / PR:** c6b1f56d997614f642182b92828c6b64030239c8 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Staged generation route and splits across two peers (synthetic: every layer remote on two peers with an injection; real Qwen3-0.6B: 14/14 and 9/9/10 with an injection).

## How it was run

cargo test -p nexus-swarm; -p nexus-runtime --lib swarm, --lib management; --test swarm_stage_lab; real model Qwen3-0.6B-Q8_0.gguf via NEXUS_SWARM_REAL_GGUF (release).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 112, failed 0, skipped 0 (tests); exit code 0; duration 39.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c6b1f56d9976` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065628Z_swarm_c6b1f56`
