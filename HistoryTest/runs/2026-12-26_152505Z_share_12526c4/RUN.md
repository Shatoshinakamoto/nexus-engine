# 2026-12-26_152505Z_share_12526c4 — Hub client against a real hub, after the merge with #594

- **Date (UTC) / duration:** 2026-12-26T15:25:05Z / 7.8 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 12526c43939e74d0aff1ae573689293490a9c923 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/csh_hub_check.sh

## How it was run

Debug runtime of this commit, gateway of nexus-p2p-network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

One line per check; ends with PASS.

passed 68, failed 0, skipped 0 (packages); exit code 0; duration 7.8 s.

## Failures and analysis

None hidden.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_152505Z_share_12526c4`
