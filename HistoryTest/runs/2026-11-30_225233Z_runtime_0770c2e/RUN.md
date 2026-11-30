# 2026-11-30_225233Z_runtime_0770c2e — NNS-1 tests after rebase onto RCR-1/RCR-2 (main f4430fb)

- **Date (UTC) / duration:** 2026-11-30T22:52:33Z / 275.2 s
- **Requested by / task or thread:** NNS-1 Neuro-Synaptic gate
- **Commit / branch / PR:** 0770c2e4a3c96dc740481981040882a75a9d9e2a / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Same NNS-0/NNS-1 tests after rebasing onto the Rubik's Cube changes to engine.rs, plus the cube slice equivalence tests to check the two do not interfere.

## How it was run

cargo test --release: nexus-ternary-kernels block_sparse; nexus-runtime lib neuro_gate; tests nns_gate and cube_slices.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 275.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225233Z_runtime_0770c2e`
