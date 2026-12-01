# 2026-12-01_093636Z_runtime-mpi-families_d168672 — Injection equals a longer prompt on every family: gate off, sffn, keep, adaptive experts (after NNS-2/NNS-3 merged)

- **Date (UTC) / duration:** 2026-12-01T09:36:36Z / 2.5 s
- **Requested by / task or thread:** MPI-2/MPI-6
- **Commit / branch / PR:** d1686723a413efb3e4c4a64fc0dd3b3dd23e55fc / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-families (integration test)
- **Machine:** cloud container

## What was tested and why

Re-run after the Neuro-Synaptic thread put the gate inside MoE experts (NNS-2, PR 393) and added the adaptive expert count (NNS-3, PR 395). Same families as before plus an expert mass=0.6 pass.

## How it was run

Synthetic fixtures, Q8_0, greedy, token by token (NEXUS_BATCHED_FORWARD=0).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test mpi_inject_families -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_093636Z_runtime-mpi-families_d168672`
