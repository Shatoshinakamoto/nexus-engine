# 2026-12-01_091524Z_runtime-nns_c66c146 — NNS-13 route tests after merging main

- **Date (UTC) / duration:** 2026-12-01T09:15:24Z / not recorded
- **Requested by / task or thread:** NNS-13 desktop settings
- **Commit / branch / PR:** c66c14649a848807677cc702fc2e3e721f76b603 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

Re-check of the NNS server, MoE and P2P profile tests on the merge of main (swarm changes) into the branch.

## How it was run

cargo test --release -p nexus-runtime --test nns_server --test nns_moe --test p2p_profile

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nns_moe 4, nns_server 2, p2p_profile 1 passed.

passed 7, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c66c14649a84` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rt-merge.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_091524Z_runtime-nns_c66c146`
