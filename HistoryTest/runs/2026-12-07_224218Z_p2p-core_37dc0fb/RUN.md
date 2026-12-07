# 2026-12-07_224218Z_p2p-core_37dc0fb — Tests whose fake PEM strings were split

- **Date (UTC) / duration:** 2026-12-07T22:42:18Z / 0.8 s
- **Requested by / task or thread:** thread: Restructure P2P-AI network for NEXUS nodes
- **Commit / branch / PR:** 37dc0fbe860e2657ef3531af54d1ef01e55163e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** p2p-core (unit test)
- **Machine:** cloud container

## What was tested and why

mesh_egress unit tests and nexus-p2p-core join_file/join_issue after splitting fake private-key headers with concat!

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib mesh_egress && cargo test -p nexus-p2p-core --test join_file --test join_issue

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_224218Z_p2p-core_37dc0fb`
