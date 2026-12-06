# 2026-12-06_201205Z_runtime-kv-store_cbbbe93 — f16 KV with branch-free half decode: real models

- **Date (UTC) / duration:** 2026-12-06T20:12:05Z / 255.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** cbbbe93368063515f12a3aeaeba7531ff3ff3a97 / not recorded
- **Area / components under test:** runtime-kv-store (integration test)
- **Machine:** cloud container

## What was tested and why

Same KV store test; f16 pages decoded without the lookup table

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 255.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cbbbe9336806` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201205Z_runtime-kv-store_cbbbe93`
