# 2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac — Real serving, batching and supervisor suites after the batched pass

- **Date (UTC) / duration:** 2026-11-28T16:36:42Z / 143.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b864acf1fc2b1aff43480f0c1706b2d6737caab (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-serving-real-after-bf (e2e test)
- **Machine:** cloud container

## What was tested and why

Existing real-model serving, batching and supervisor tests rerun with the batched pass on

## How it was run

three python real tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 25, failed 0, skipped 0 (tests); exit code 0; duration 143.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_serving_real.py; python3 -I tests/real/runtime/test_batching_real.py; python3 -I tests/real/runtime/test_supervisor_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac`
