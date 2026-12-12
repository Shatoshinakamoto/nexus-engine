# 2026-12-12_153514Z_runtime_7833d31 — P2P-AI Network Split, Files and Account control routes (nexus-runtime p2p tests)

- **Date (UTC) / duration:** 2026-12-12T15:35:14Z / 3.8 s
- **Requested by / task or thread:** P2P-AI Network remaining pages thread
- **Commit / branch / PR:** 7833d317b233f2f6c5308100f2b0f54b8f43a48d / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Live HTTP tests of the three new owner-local routes (split, files, account) plus the existing p2p control and node routes, and the p2p unit tests, after adding the Split, Files and Account pages.

## How it was run

cargo test of nexus-runtime only, five integration test files and the p2p_ unit tests; the account test runs against a fake account service on 127.0.0.1.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 26, failed 0, skipped 1 (tests); exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test p2p_split_routes --test p2p_files_routes --test p2p_account_routes --test p2p_control_routes --test p2p_node_routes; cargo test -p nexus-runtime --lib p2p_

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153514Z_runtime_7833d31`
