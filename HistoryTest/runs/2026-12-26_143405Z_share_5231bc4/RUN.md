# 2026-12-26_143405Z_share_5231bc4 — Hub client against a real hub, with packs, publishers and votes (CSH-10, 18, 37, 43, 50, 54, 57)

- **Date (UTC) / duration:** 2026-12-26T14:34:05Z / 7.2 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/csh_hub_check.sh with the gateway of nexus-p2p-network, branch claude/project-thread-1v2ag8.

## How it was run

Two real runtimes and one real gateway on loopback.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The log holds one line per check and ends with PASS, or stops at the first check that fails.

passed 68, failed 0, skipped 0 (packages); exit code 0; duration 7.2 s.

## Failures and analysis

None hidden: the first failed check ends the run.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

docs/commands/csh-hub-check.md

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143405Z_share_5231bc4`
