# 2026-12-08_225352Z_sitelearn_8b539a4 — SL-9 .dbrt parity: Rust exporter vs arena Python builder and Runtime

- **Date (UTC) / duration:** 2026-12-08T22:53:52Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8b539a4a2d96d1a3c1918459c7dca289010ed9c2 / not recorded
- **Area / components under test:** sitelearn (eval test)
- **Machine:** cloud container

## What was tested and why

Tensor-by-tensor comparison (f8 rtol 1e-12, f4 rtol 1e-6, ints exact) of nexus-catdb export-dbrt output against arena-nexus-engine dbrt tree.build/compile_fused/lindex/token_hash on the same ragged catdb (passages at internal nodes, non-ASCII tokens); arena store.TensorFile verify=full; arena Runtime greedy+flat classify

## How it was run

fixture catdb taught with the nexus-catdb CLI (9 passages, 6 categories), two exports (whole f8, sub-tree web f4), scripts/sitelearn_dbrt_parity.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt; arena repo at arena-nexus-engine/dbrt; numpy 2.5.3

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_225352Z_sitelearn_8b539a4`
