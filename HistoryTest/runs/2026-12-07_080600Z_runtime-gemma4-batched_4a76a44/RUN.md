# 2026-12-07_080600Z_runtime-gemma4-batched_4a76a44 — Gemma 4 E2B prefill A/B through the sweep route: token by token vs batched

- **Date (UTC) / duration:** 2026-12-07T08:06:00Z / 1159.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a76a44702dd21517d7c5b9e633b4f0f75e18ce0 / not recorded
- **Area / components under test:** runtime-gemma4-batched (bench test)
- **Machine:** cloud container

## What was tested and why

One ranked sweep cycle (4 real-doc slices, ~1,900 prompt tokens, 16 reply tokens) through POST /v1/nexus/sweep/run, NEXUS_BATCHED_FORWARD=0 vs default, two calls each (first includes model load)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1159.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4a76a44702dd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/prefill_ab.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080600Z_runtime-gemma4-batched_4a76a44`
