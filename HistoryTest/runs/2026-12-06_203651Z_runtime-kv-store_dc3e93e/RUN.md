# 2026-12-06_203651Z_runtime-kv-store_dc3e93e — Long-prompt time split: prefill vs decode per KV dtype

- **Date (UTC) / duration:** 2026-12-06T20:36:51Z / 153.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc3e93e13d9ddaa797eddd543bcf1a30906f9a7c / not recorded
- **Area / components under test:** runtime-kv-store (bench test)
- **Machine:** cloud container

## What was tested and why

Where the compressed-KV long-prompt gap is: time to first token (prefill) and decode ms/token for f32, f16, int8c, two runs each, F16C build dc3e93e.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 153.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dc3e93e13d9d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_203651Z_runtime-kv-store_dc3e93e`
