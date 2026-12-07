# 2026-12-07_070005Z_shared-prefix-tiles_e79f082 — Shared-prefix tiles in the engine: prefill and shared-prompt batch, on vs off

- **Date (UTC) / duration:** 2026-12-07T07:00:05Z / 213.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e79f082879ef410c334a2e36f7525d7eed6d4610 / not recorded
- **Area / components under test:** shared-prefix-tiles (bench test)
- **Machine:** cloud container

## What was tested and why

Release build of this commit. Prefill (time to first token) of a ~1.5K-token prompt on Qwen2.5-0.5B and SmolLM2-135M, and wall time of 8 concurrent SmolLM2 requests sharing a ~1K-token system prompt (prefix cache, batching, 64 new tokens), NEXUS_ATTN_SHARED_TILES 1 vs 0, two alternating rounds.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 213.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e79f082879ef` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070005Z_shared-prefix-tiles_e79f082`
