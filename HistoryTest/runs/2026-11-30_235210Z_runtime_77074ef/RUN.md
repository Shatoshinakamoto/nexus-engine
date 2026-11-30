# 2026-11-30_235210Z_runtime_77074ef — NNS-1b unit and synthetic tests

- **Date (UTC) / duration:** 2026-11-30T23:52:10Z / 154.0 s
- **Requested by / task or thread:** NNS-1b Neuro-Synaptic gate
- **Commit / branch / PR:** 77074ef729d4df3796de020fb5d5b7f37b27cff5 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Block-major sparse kernel, sparse modes parser, input-major modes near-dense with nothing dropped, earlier NNS-1 tests, cube slice equivalence.

## How it was run

cargo test --release: nexus-ternary-kernels block_sparse; nexus-runtime lib neuro_gate; tests nns_gate (synthetic only) and cube_slices.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 154.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_235210Z_runtime_77074ef`
