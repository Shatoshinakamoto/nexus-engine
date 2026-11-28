# 2026-11-28_165154Z_runtime-health-probe-real-final_7d830c4 — Real server suites with health probe

- **Date (UTC) / duration:** 2026-11-28T16:51:54Z / 136.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7d830c44a7efae0a48d8ac32a60185f83b602f0a (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-health-probe-real-final (e2e test)
- **Machine:** cloud container

## What was tested and why

Real supervisor, batching, serving and batched-forward-adjacent suites

## How it was run

four python real tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 136.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_supervisor_real.py; test_batching_real.py; test_serving_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_165154Z_runtime-health-probe-real-final_7d830c4`
