# 2026-12-01_062721Z_runtime-nns_a083c46 — Merge-head tests: NNS suites plus MPI families with the gate on MoE

- **Date (UTC) / duration:** 2026-12-01T06:27:21Z / 146.5 s
- **Requested by / task or thread:** NNS-2, NNS-6 auto-load, NNS-1e
- **Commit / branch / PR:** a083c466517fb48243556d2f56c748b39a2bec86 / not recorded
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

After merging main: the NNS synthetic suites and mpi_inject_families (which runs packed MoE, MoE safetensors and DeepSeek models with sffn on, now gating their experts) and the runtime library tests.

## How it was run

cargo test --release -p nexus-runtime --test nns_moe --test nns_nxn --test nns_recover --test mpi_inject_families; cargo test --release -p nexus-runtime --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 811, failed 0, skipped 3 (tests); exit code 0; duration 146.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a083c466517f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_062721Z_runtime-nns_a083c46`
