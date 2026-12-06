# 2026-12-06_074531Z_runtime-latency_fc3d187 — LAT-1..6 unit tests on merged main (runtime + kernels lib)

- **Date (UTC) / duration:** 2026-12-06T07:45:31Z / 19.5 s
- **Requested by / task or thread:** thread: Find latency improvements across source code
- **Commit / branch / PR:** fc3d187d2878efd01fe1640f916d3490c0b3f96a (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Library unit tests of nexus-runtime and nexus-ternary-kernels after merging the LAT-1..6 latency fast paths with origin/main: spin pool stress tests, bit-identical AVX2 attention, BPE rank equivalence, sampler, and all existing lib tests.

## How it was run

cargo test --release --lib on the cloud box (4 vCPU) with CARGO_TARGET_DIR outside the repo.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 975, failed 0, skipped 5 (tests); exit code 0; duration 19.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime -p nexus-ternary-kernels --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_074531Z_runtime-latency_fc3d187`
