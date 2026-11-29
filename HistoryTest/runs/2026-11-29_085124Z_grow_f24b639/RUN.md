# 2026-11-29_085124Z_grow_f24b639 — Model growth: unit and integration tests

- **Date (UTC) / duration:** 2026-11-29T08:51:24Z / 0.4 s
- **Requested by / task or thread:** Grow .nxm models to 600B
- **Commit / branch / PR:** f24b639753f6ff3615c88f402fc31c4161162e10 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (unit test)
- **Machine:** cloud container

## What was tested and why

grow_native unit tests (plan validation, block-scale scaling for every quant type, rope order, router) and tests/grow_native.rs (depth, widen, moe, qwen2 relabel, refusals, overwrite refusal, grow from/into .nxm with tamper refusal) on synthetic GGUF models.

## How it was run

cargo test --release -p nexus-runtime --test grow_native and --lib grow_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f24b639753f6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_085124Z_grow_f24b639`
