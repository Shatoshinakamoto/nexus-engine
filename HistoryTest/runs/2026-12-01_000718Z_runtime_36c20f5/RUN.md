# 2026-12-01_000718Z_runtime_36c20f5 — NNS-1b tests after merging main (RCR-5 per-session adapters)

- **Date (UTC) / duration:** 2026-12-01T00:07:18Z / 1.3 s
- **Requested by / task or thread:** NNS-1b Neuro-Synaptic gate
- **Commit / branch / PR:** 36c20f52305685bdf825e78df24bce6639b18b0c / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

NNS tests and cube tests after resolving the apply_adapter signature conflict with RCR-5.

## How it was run

cargo test --release: nexus-ternary-kernels block_sparse; nexus-runtime lib neuro_gate; tests nns_gate and cube_slices.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 1.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_000718Z_runtime_36c20f5`
