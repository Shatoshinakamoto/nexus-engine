# 2026-11-30_224728Z_runtime_9ca3e3d — NNS-0/NNS-1 unit and synthetic tests

- **Date (UTC) / duration:** 2026-11-30T22:47:28Z / 4.4 s
- **Requested by / task or thread:** NNS-1 Neuro-Synaptic gate
- **Commit / branch / PR:** 9ca3e3d21fe73ca580a63a0d25074864c2ebb93b / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Block-masked kernels (bit-identical with all blocks active, equal to dense on zeroed input, bad lists refused), gate parser and selection, engine gate off by default and bit-exact restore.

## How it was run

cargo test --release on nexus-ternary-kernels block_sparse, nexus-runtime lib neuro_gate, nexus-runtime test nns_gate (synthetic Q8_0 model; real-model test skips without NEXUS_NNS_MODEL).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 4.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_224728Z_runtime_9ca3e3d`
