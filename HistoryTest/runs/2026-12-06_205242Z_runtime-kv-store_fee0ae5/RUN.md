# 2026-12-06_205242Z_runtime-kv-store_fee0ae5 — Compressed KV final check (block decode + F16C)

- **Date (UTC) / duration:** 2026-12-06T20:52:42Z / 171.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fee0ae5b206b1bb91279f2b651d73ceeaed4759c / not recorded
- **Area / components under test:** runtime-kv-store (integration test)
- **Machine:** cloud container

## What was tested and why

Real Qwen2.5-0.5B and SmolLM2: greedy tokens, KV memory and long-prompt speed for f16/int8c vs f32 on fee0ae5 (release binaries rebuilt from it).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 171.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fee0ae5b206b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_205242Z_runtime-kv-store_fee0ae5`
