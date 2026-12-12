# 2026-12-12_135455Z_runtime-elastic_89d7810 — CQ3 elastic copies from K-quant experts: unit tests

- **Date (UTC) / duration:** 2026-12-12T13:54:55Z / 0.4 s
- **Requested by / task or thread:** Mirage vision thread
- **Commit / branch / PR:** 89d7810d989f325bdcf447005549072eb1ae74fb (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-elastic (unit test)
- **Machine:** cloud container

## What was tested and why

bits=3 now copies Q4_K/Q5_K/Q6_K experts (mixed per projection). Tests: CQ3 from Q4_K+Q4_K+Q6_K matches the dequantised row, short data / unsupported type / unaligned width refused, plus all existing elastic tests.

## How it was run

cargo test --release -p nexus-runtime --lib neuro_elastic

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 1 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib neuro_elastic

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135455Z_runtime-elastic_89d7810`
