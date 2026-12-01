# 2026-12-01_065134Z_runtime-nns_3f9161d — NNS-3 tests: expert mass parsing, trimming, synthetic MoE

- **Date (UTC) / duration:** 2026-12-01T06:51:34Z / 0.6 s
- **Requested by / task or thread:** NNS-3
- **Commit / branch / PR:** 3f9161d9b3c8f409b1b7c1591b6c2960998a15c8 / not recorded
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Expert-mass parser and trim unit tests; synthetic MoE: off by default, mass=1 bit-identical, mass 0.5 runs half the experts, bad values refused; the other NNS-2 MoE tests.

## How it was run

cargo test --release -p nexus-runtime --test nns_moe; cargo test --release -p nexus-runtime --lib neuro_gate

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3f9161d9b3c8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_065134Z_runtime-nns_3f9161d`
