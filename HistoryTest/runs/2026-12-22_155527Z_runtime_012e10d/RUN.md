# 2026-12-22_155527Z_runtime_012e10d — Runtime tests that use the catalog index, after the score fix, on the merged tree

- **Date (UTC) / duration:** 2026-12-22T15:55:27Z / 660.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 012e10df07f90437093f2c7477c4d0e976db7f19 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

NBS-26 fix: a listing with its licence text shows the score of its one content file. The runtime's share routes, the hub lab and the community lab read the same index (schema version 2), so they were run on the tree merged with main 8044f739b

## How it was run

cargo fmt --check and clippy with warnings as errors for nexus-bench and nexus-share; cargo test -p nexus-runtime --lib -- share, --test share_hub_lab --test share_community_lab; Rust 1.100.1 debug build

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 38, failed 0, skipped 1; duration 660.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

the commands of command.txt at this commit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/merged_checks.out`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_155527Z_runtime_012e10d`
