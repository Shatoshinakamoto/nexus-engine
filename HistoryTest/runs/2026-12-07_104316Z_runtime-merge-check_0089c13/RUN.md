# 2026-12-07_104316Z_runtime-merge-check_0089c13 — Post-merge check of main: arena/runtime suites

- **Date (UTC) / duration:** 2026-12-07T10:43:16Z / 209.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 / not recorded
- **Area / components under test:** runtime-merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

After many threads merged into main: prefix flights, admission, tiles, KV store, batch tests still pass

## How it was run

cargo test -p nexus-runtime --lib batch kv_ + --test runtime_integration --test lat11_prefill_attention --test swa_reclaim; cargo test -p nexus-ternary-kernels --lib shared_prefix

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 91, failed 0, skipped 3 (tests); exit code 0; duration 209.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0089c137521f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_104316Z_runtime-merge-check_0089c13`
