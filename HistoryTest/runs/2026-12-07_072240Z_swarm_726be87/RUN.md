# 2026-12-07_072240Z_swarm_726be87 — SWM-11: batched compute inside swarm stages

- **Date (UTC) / duration:** 2026-12-07T07:22:40Z / 213.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 726be874 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** cloud container

## What was tested and why

Stage rows run through forward_batch_layers in chunks of 128 (bit-identical to rows one at a time, context-length bound); real Qwen3-0.6B split 14/14 and 9/9/10 same tokens; 225-token prompt split across two nodes same tokens, timed with batched on and off.

## How it was run

Cloud container, release build, loopback QUIC; model Qwen3-0.6B-Q8_0.gguf (not in repo, 639446688 bytes).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 213.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts in command.txt; NEXUS_SWARM_REAL_GGUF=<Qwen3-0.6B-Q8_0.gguf> cargo test --release --test swarm_stage_lab real_gguf -- --nocapture (with NEXUS_BATCHED_FORWARD=1 and =0)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_072240Z_swarm_726be87`
