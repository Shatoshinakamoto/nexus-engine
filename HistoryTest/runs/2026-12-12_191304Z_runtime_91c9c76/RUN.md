# 2026-12-12_191304Z_runtime_91c9c76 — NXDB-32 prefix-disk tests after merging origin/main

- **Date (UTC) / duration:** 2026-12-12T19:13:04Z / 1194.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 91c9c76ad / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

NXDB-32 persistent prompt-prefix KV (prefix_disk unit tests + nxdb32_prefix_disk integration tests) re-run on the merge of local NXDB-9c/NXDB-32 commits with origin/main, before pushing

## How it was run

cargo test --release on the merged tree in the cloud container; a guard-model evaluation ran on the same cores

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 1194.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib prefix_disk && cargo test --release -p nexus-runtime --test nxdb32_prefix_disk

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_191304Z_runtime_91c9c76`
