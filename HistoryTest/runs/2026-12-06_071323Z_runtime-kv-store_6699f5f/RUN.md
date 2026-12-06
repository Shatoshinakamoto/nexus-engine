# 2026-12-06_071323Z_runtime-kv-store_6699f5f — Compressed KV pages (f16, int8c) on real Qwen2.5-0.5B and SmolLM2-135M

- **Date (UTC) / duration:** 2026-12-06T07:13:23Z / 483.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6699f5fbc71e478e5a745725b248352d1d762ff4 / not recorded
- **Area / components under test:** runtime-kv-store (integration test)
- **Machine:** cloud container

## What was tested and why

AR-21/RTM-8 opt-in KV formats: greedy-token agreement with exact f32, KV bytes, tok/s; gates fixed before the run

## How it was run

tests/real/runtime/test_kv_store_real.py, 6 prompts per model (4 reference + 2 long repo-file prompts), 48 greedy tokens, F16 compile policy

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 483.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6699f5fbc71e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_071323Z_runtime-kv-store_6699f5f`
