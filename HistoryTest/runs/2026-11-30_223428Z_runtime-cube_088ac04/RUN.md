# 2026-11-30_223428Z_runtime-cube_088ac04 — RCR-1 layer-slice lattice: sliced/staggered runs vs whole pass

- **Date (UTC) / duration:** 2026-11-30T22:34:28Z / 29.7 s
- **Requested by / task or thread:** thread: Plan Rubik's Cube runtime for all models
- **Commit / branch / PR:** 088ac040d560582cfb7b9a025ec5887b1865cc40 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (unit test)
- **Machine:** cloud container

## What was tested and why

Rubik's Cube runtime RCR-1: cutting the forward pass into layer slices (cube_begin/advance/finish), with sessions staggered across slices, must give bit-identical logits to forward_token / forward_batch for dense, MoE, Mamba and hybrid models; misuse must fail closed. Also re-runs the runtime suites touched by the forward_token / forward_batch refactor.

## How it was run

cargo test -p nexus-runtime --test cube_slices --test runtime_integration --test mla_native --test lora_native --test embeddings_native --test vision_native (synthetic deterministic fixtures, no real weights)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 80, failed 0, skipped 3 (tests); exit code 0; duration 29.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test cube_slices

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_223428Z_runtime-cube_088ac04`
