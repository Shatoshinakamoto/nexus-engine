# 2026-12-06_204523Z_runtime-kv-store_a4cc9c5 — Prefill vs decode split after block decode

- **Date (UTC) / duration:** 2026-12-06T20:45:23Z / 142.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a4cc9c56a01ee8b1b9995f3bbc4aee2d9693df41 / not recorded
- **Area / components under test:** runtime-kv-store (bench test)
- **Machine:** cloud container

## What was tested and why

Same split probe as 203651Z on a4cc9c5 (KV head decoded into a block, f32 AVX2 kernel reused, F16C reverted). Release binaries rebuilt from a4cc9c5.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 142.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a4cc9c56a01e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_204523Z_runtime-kv-store_a4cc9c5`
