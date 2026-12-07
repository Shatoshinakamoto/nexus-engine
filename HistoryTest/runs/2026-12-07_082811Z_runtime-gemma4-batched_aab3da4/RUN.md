# 2026-12-07_082811Z_runtime-gemma4-batched_aab3da4 — Gemma 4 E2B batched prefill: where the time goes (layer profile)

- **Date (UTC) / duration:** 2026-12-07T08:28:11Z / 71.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aab3da4b96ff16851bd9531ef073be8f27c38231 / not recorded
- **Area / components under test:** runtime-gemma4-batched (bench test)
- **Machine:** cloud container

## What was tested and why

gemma4_e2b_batched_prefill_matches_token_path with NEXUS_LAYER_PROFILE=1: token path vs batched times on 6 and 146 tokens, and a prompt-only batched pass

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 71.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aab3da4b96ff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082811Z_runtime-gemma4-batched_aab3da4`
