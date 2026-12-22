# 2026-12-22_151130Z_bench_125f885 — nexus-bench refuses options it does not take; a model with its licence text shows its score (NBS-56, NBS-26)

- **Date (UTC) / duration:** 2026-12-22T15:11:30Z / 17.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 125f8850686b8088c6c8b8a57dd259fe4a6e8315 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

NBS-56: every option of the tool on every command, repeats, missing values, one-dash words, too many files, help text = table = docs page, nothing signed or written after a mistyped option. NBS-26: a listing with its licence text matches the score of its model file, a package with more content does not, an older index is refilled on open. Plus all other tests of both crates

## How it was run

cargo test --locked -p nexus-bench -p nexus-share, on the tree merged with main

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 234, failed 0, skipped 0 (tests); exit code 0; duration 17.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-bench -p nexus-share

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_151130Z_bench_125f885`
