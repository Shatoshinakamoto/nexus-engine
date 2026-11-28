# 2026-11-28_133245Z_w2-roundtrip_f74ecca — W2 round trips re-run after the follow-up fixes

- **Date (UTC) / duration:** 2026-11-28T13:32:45Z / 26.0 s
- **Requested by / task or thread:** W2-formats-thread
- **Commit / branch / PR:** f74ecca73fc1f9b91c8c5e3c93f4bd24ca7b134e / not recorded
- **Area / components under test:** w2-roundtrip (e2e test)
- **Machine:** cloud container

## What was tested and why

same driver as the first W2 round-trip run; compile-nxm output now loads, unpack returns config.json, trailing bytes refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 26.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run --profile release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_133245Z_w2-roundtrip_f74ecca`
