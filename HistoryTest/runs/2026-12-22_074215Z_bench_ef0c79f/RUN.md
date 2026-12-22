# 2026-12-22_074215Z_bench_ef0c79f — Decentralized benchmark queue records (NBS-32/33): crate tests

- **Date (UTC) / duration:** 2026-12-22T07:42:15Z / 8.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ef0c79f8c85e87f6ffc3827d15238f4f052b5f65 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-bench: job, witness and claim records, queue order, claim winner with admission list, signed verification draws, plus every older crate test

## How it was run

cargo test -p nexus-bench

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 0 (tests); exit code 0; duration 8.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ef0c79f8c85e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_074215Z_bench_ef0c79f`
