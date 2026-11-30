# 2026-11-30_091337Z_aggregator_983efc5 — NT-14b factored aggregation + fuzz

- **Date (UTC) / duration:** 2026-11-30T09:13:37Z / 671.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 983efc5 / claude/project-thread-ys5ujq
- **Area / components under test:** aggregator (unit test)
- **Machine:** cloud container

## What was tested and why

aggregate unit tests (factored inner products = dense, factored Multi-Krum = dense Multi-Krum, stacked SVD exact, a DeepSeek q_b_proj-sized target [24576x1536] combined under a 4 M element cap, factored trimmed mean / median / trust), nxu tests, aggregate_cli, nxu_cli, then 120 s of libFuzzer + ASan on fuzz_nxu_signed (dense and factored paths) and fuzz_nxu_file

## How it was run

cargo test --release -p nexus-runtime --lib aggregate; --lib nxu; --test aggregate_cli --test nxu_cli; cargo +nightly fuzz run ... -max_total_time=120

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 32, failed 0, skipped 0 (tests); exit code 0; duration 671.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `983efc5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_091337Z_aggregator_983efc5`
