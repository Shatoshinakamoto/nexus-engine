# 2026-12-06_072854Z_runtime-kv-store_7935d4a — Compressed KV pages (f16 table reads, int8c) on real Qwen2.5-0.5B and SmolLM2-135M

- **Date (UTC) / duration:** 2026-12-06T07:28:54Z / 417.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7935d4a065e147e0b96d71b74ba4873b5b7d6e9d (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-kv-store (integration test)
- **Machine:** cloud container

## What was tested and why

AR-21/RTM-8 opt-in KV formats after the f16 table-read change: greedy-token agreement with exact f32, KV bytes, tok/s

## How it was run

tests/real/runtime/test_kv_store_real.py, 6 prompts per model (4 reference + 2 long repo-file prompts), 48 greedy tokens, F16 compile policy; gates fixed before the first run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 417.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7935d4a065e1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_072854Z_runtime-kv-store_7935d4a`
